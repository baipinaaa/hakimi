//! [fork] 把命中挑战白名单的请求交给 BoringSSL + 可配置 h2。
//!
//! 只有 `advanced.challenge.domains` 里列出的域名会走到这里，其余请求仍然走
//! `hyper` + `rustls` 那条调好的链路。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::config::VerifyMode;
use crate::decision::ConnectPlan;
use crate::proxy::{ProxyBody, ProxyContext};
use crate::strategy::{FailureReason, TlsMode};

use super::tls;

/// 整条链路（TCP → TLS → h2 → 响应头）的上限。
const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(20);

/// 响应体的空闲读取上限：超过这个时间还没读完，就带着已有数据返回。
///
/// Cloudflare 判定慢的时候会先把响应头吐出来、再把 body 挂住；整体 20 秒超时
/// 会把「已经拿到的头」一起丢掉，日志里就只剩一句 `TlsTimeout`，看不出是哪一段
/// 卡住。分开计时 + 空闲超时才能定位。
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// 每个 (域名, IP, 模式) 最多留几条连接。
const POOL_PER_KEY: usize = 2;

/// 全部域名加起来最多留几条连接，防止长时间运行后越攒越多。
const POOL_MAX_TOTAL: usize = 32;

/// 空闲多久之后不再复用。与 dev-sidecar 的 `ECH_FREE_SOCKET_TIMEOUT` 对齐：
/// 留太久容易复用到被中间设备静默掐断的半死连接，留 5 秒刚好够同一批并发请求共享。
const POOL_IDLE: Duration = Duration::from_secs(5);

/// 同时进行 TCP + TLS(ECH) + h2 握手的上限。
///
/// dev-sidecar 的 `EchHttpsAgent` 里写着同样的结论：一次几十个请求同时做 ECH 握手
/// 时，这条网络会丢掉其中约一半的 ClientHello，超时还会被记成「IP 的 ECH 不可用」。
/// 限到浏览器同级别（8）之后，每批握手都明显更容易成功。
const HANDSHAKE_LIMIT: usize = 8;

/// 一条可复用的挑战连接。
struct PooledConn {
    sender: http2::client::SendRequest<bytes::Bytes>,
    last_used: Instant,
}

static POOL: OnceLock<Mutex<HashMap<String, Vec<PooledConn>>>> = OnceLock::new();

/// 新建握手的并发闸门。放在静态里，跨请求共享。
static HANDSHAKE_SLOTS: Semaphore = Semaphore::const_new(HANDSHAKE_LIMIT);

/// 该域名是否要求走拟真客户端。
pub fn enabled_for(ctx: &ProxyContext, host: &str) -> bool {
    ctx.config.snapshot().advanced.challenge.matches(host)
}

/// 用挑战链路发一次请求。
///
/// 失败时直接报错：请求体已经被读成了 `Bytes`，没有可供下游重放的东西，这条
/// 路径的语义就是「要么像 Chrome，要么明确失败」。
pub async fn send(
    ctx: &ProxyContext,
    req: Request<Incoming>,
    host: &str,
    port: u16,
) -> Result<Response<ProxyBody>> {
    let mut cursor = match ctx.engine.route_normalized(host, port, true) {
        crate::decision::Route::Group(cursor) => *cursor,
        crate::decision::Route::Bypass(_) | crate::decision::Route::Blocked(_) => {
            return Err(anyhow!("{host} 不在任何站点组里，挑战链路没有候选地址"))
        }
    };

    let (mut parts, body) = req.into_parts();
    // CONNECT 之后的请求是 origin-form（`/path`），而 h2 要从 URI 里取
    // `:scheme` 与 `:authority`。补成绝对 URI，顺带省掉手工拼 Host 头。
    {
        let authority = if port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let path = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        parts.uri = format!("https://{authority}{path}")
            .parse()
            .map_err(|error| anyhow!("构造上游 URI 失败: {error}"))?;
    }
    let body = body
        .collect()
        .await
        .map_err(|error| anyhow!("读取请求体失败: {error}"))?
        .to_bytes();

    // 逐个候选真连。失败原因全部留下：只报最后一条时，最后一个候选往往是
    // 本机根本没有出口的 IPv6，报出来的是 10051，真正的原因（前面那几个
    // IPv4 的证书或 ECH 失败）反而被盖掉了。
    let mut failures: Vec<String> = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        let started = Instant::now();
        tracing::info!(
            "[challenge] {host} 尝试 mode={:?} ip={} sni={:?}",
            plan.mode,
            plan.ip,
            plan.sni
        );
        match attempt(&plan, &parts, &body).await {
            Ok(response) => {
                cursor.note_success(Arc::new(plan), started.elapsed().as_millis() as u64);
                return Ok(response);
            }
            Err((reason, detail)) => {
                tracing::info!(
                    "[challenge] {host} 失败 mode={:?} ip={} reason={reason:?} {detail}",
                    plan.mode,
                    plan.ip
                );
                if failures.len() < 4 {
                    failures.push(detail.clone());
                }
                cursor.note_failure(&plan, reason, detail);
            }
        }
    }

    if failures.is_empty() {
        return Err(anyhow!("挑战链路没有可用候选"));
    }
    Err(anyhow!("挑战链路的候选全部失败: {}", failures.join(" | ")))
}

/// 用一条候选计划完成 TCP + TLS + HTTP/2 请求。
async fn attempt(
    plan: &ConnectPlan,
    parts: &http::request::Parts,
    body: &bytes::Bytes,
) -> Result<Response<ProxyBody>, (FailureReason, String)> {
    match timeout(CHALLENGE_TIMEOUT, exchange(plan, parts, body)).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(error)) => Err((classify(&error), format!("{error:#}"))),
        Err(_) => Err((
            FailureReason::TlsTimeout,
            format!("挑战链路超过 {CHALLENGE_TIMEOUT:?}"),
        )),
    }
}

/// 连接池的键：同一域名、同一 IP、同一种 SNI/校验组合才能复用同一条 h2 连接。
fn connection_key(plan: &ConnectPlan) -> String {
    format!(
        "{}|{}|{}|{:?}|{}|{:?}",
        plan.domain,
        plan.ip,
        plan.port,
        plan.mode,
        plan.verify != VerifyMode::Off,
        plan.sni
    )
}

fn pool() -> &'static Mutex<HashMap<String, Vec<PooledConn>>> {
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 取一条可复用的连接。顺手把过期的那批清掉。
fn pool_get(key: &str) -> Option<http2::client::SendRequest<bytes::Bytes>> {
    let now = Instant::now();
    let mut map = match pool().lock() {
        Ok(map) => map,
        Err(poisoned) => poisoned.into_inner(),
    };
    let conns = map.get_mut(key)?;
    conns.retain(|conn| now.duration_since(conn.last_used) <= POOL_IDLE);
    let conn = conns.last_mut()?;
    conn.last_used = now;
    Some(conn.sender.clone())
}

/// 回收一条刚建好的连接。
fn pool_put(key: String, sender: http2::client::SendRequest<bytes::Bytes>) {
    let now = Instant::now();
    let mut map = match pool().lock() {
        Ok(map) => map,
        Err(poisoned) => poisoned.into_inner(),
    };
    // 先按「连接总数」判断，超了就把过期的全清掉再看一次；还超就直接不存
    // （这条连接照常可用，只是不回收）。
    if map.values().map(Vec::len).sum::<usize>() >= POOL_MAX_TOTAL {
        map.retain(|_, conns| {
            conns.retain(|conn| now.duration_since(conn.last_used) <= POOL_IDLE);
            !conns.is_empty()
        });
        if map.values().map(Vec::len).sum::<usize>() >= POOL_MAX_TOTAL {
            return;
        }
    }
    let conns = map.entry(key).or_default();
    if conns.len() >= POOL_PER_KEY {
        conns.remove(0);
    }
    conns.push(PooledConn {
        sender,
        last_used: now,
    });
}

/// 丢掉某个键下的全部连接（复用失败时调用）。
fn pool_drop(key: &str) {
    let mut map = match pool().lock() {
        Ok(map) => map,
        Err(poisoned) => poisoned.into_inner(),
    };
    map.remove(key);
}

/// 建一条新连接，返回 `(sender, tcp_ms, tls_ms)`。
///
/// 握手段受 [`HANDSHAKE_SLOTS`] 约束：并发过高时宁可排队，也不要一起把 ClientHello
/// 打出去然后一起超时。
async fn open_connection(
    plan: &ConnectPlan,
) -> Result<(http2::client::SendRequest<bytes::Bytes>, u128, u128)> {
    let _slot = HANDSHAKE_SLOTS
        .acquire()
        .await
        .map_err(|error| anyhow!("获取握手名额失败: {error}"))?;

    let started = Instant::now();
    let stream = TcpStream::connect((plan.ip, plan.port))
        .await
        .map_err(|error| anyhow!("连接 {}:{} 失败: {error}", plan.ip, plan.port))?;
    let tcp_ms = started.elapsed().as_millis();

    // `FakeSni` 用配置的别名握手；`Real`/`Ech` 用域名本身。校验名与 SNI 保持
    // 一致，因为 CloudFront 这类前置只签自己名字的证书。
    let sni = match plan.mode {
        TlsMode::FakeSni => plan.sni.clone().unwrap_or_else(|| plan.domain.clone()),
        _ => plan.domain.clone(),
    };
    let verify = plan.verify != VerifyMode::Off;

    // ALPN 与 Chrome 对齐：h2 优先，但保留 http/1.1 兜底。
    let stream = tls::connect(
        stream,
        &sni,
        tls::chrome(),
        plan.ech_config.as_deref(),
        &[b"h2", b"http/1.1"],
        verify,
    )
    .await?;
    let tls_ms = started.elapsed().as_millis();

    // 必须走自定义 Builder：`http2::client::handshake` 用的是默认 SETTINGS 与默认
    // 伪头顺序，那样 h2.rs 里那两套 Chrome 参数就白定义了。
    let mut h2_builder = http2::client::Builder::new();
    let _ = h2_builder.settings_order(super::h2::settings_order());
    let _ = h2_builder.headers_pseudo_order(super::h2::pseudo_order());
    // `settings_order` 只排顺序，真正发给对端的**值**要在这些 setter 上给。
    // 不设窗口就用 h2 的默认 65535：服务端发满连接窗口就停下来等 WINDOW_UPDATE，
    // 表现为「响应头 200、body 恰好 65535 字节、之后一直没数据」——2026-12-02 实测
    // linux.do 就是这样卡了 10 秒。四个值与 Chrome 的 SETTINGS 帧一一对应。
    let _ = h2_builder.header_table_size(super::h2::CHROME_SETTING_VALUES[0]);
    let _ = h2_builder.enable_push(super::h2::CHROME_SETTING_VALUES[1] != 0);
    let _ = h2_builder.initial_window_size(super::h2::CHROME_SETTING_VALUES[2]);
    let _ = h2_builder.max_header_list_size(super::h2::CHROME_SETTING_VALUES[3]);
    let _ = h2_builder.initial_connection_window_size(super::h2::CHROME_CONNECTION_WINDOW);
    let (sender, connection) = h2_builder
        .handshake::<_, bytes::Bytes>(stream)
        .await
        .map_err(|error| anyhow!("HTTP/2 握手失败: {error}"))?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!("挑战链路的 HTTP/2 连接结束: {error}");
        }
    });

    tracing::debug!(
        "[challenge] {} 新建连接 tcp={tcp_ms}ms tls={tls_ms}ms",
        plan.domain
    );
    Ok((sender, tcp_ms, tls_ms))
}

async fn exchange(
    plan: &ConnectPlan,
    parts: &http::request::Parts,
    body: &bytes::Bytes,
) -> Result<Response<ProxyBody>> {
    let key = connection_key(plan);
    let started = Instant::now();

    // 先试连接池：命中就只发一次请求，不再握手。
    if let Some(mut sender) = pool_get(&key) {
        match send_on(&mut sender, parts, body, started, 0, 0, true).await {
            Ok(response) => return Ok(response),
            Err(error) => {
                // GOAWAY、被中间设备掐断、或服务端重置流：这条连接不能再用。
                pool_drop(&key);
                tracing::debug!("[challenge] {} 复用连接失效，重建: {error:#}", plan.domain);
            }
        }
    }

    let (mut sender, tcp_ms, tls_ms) = open_connection(plan).await?;
    pool_put(key, sender.clone());
    send_on(&mut sender, parts, body, started, tcp_ms, tls_ms, false).await
}

#[allow(clippy::too_many_arguments)]
async fn send_on(
    sender: &mut http2::client::SendRequest<bytes::Bytes>,
    parts: &http::request::Parts,
    body: &bytes::Bytes,
    started: Instant,
    tcp_ms: u128,
    tls_ms: u128,
    reused: bool,
) -> Result<Response<ProxyBody>> {
    let mut request = Request::builder()
        .method(parts.method.clone())
        .uri(&parts.uri)
        .version(http::Version::HTTP_2);
    for (name, value) in parts.headers.iter() {
        // 逐跳头由 h2 自己生成；`host` 会被 :authority 取代。
        if matches!(
            name.as_str(),
            "connection"
                | "proxy-connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "host"
        ) {
            continue;
        }
        request = request.header(name, value);
    }
    let request = request
        .body(())
        .map_err(|error| anyhow!("构造 HTTP/2 请求失败: {error}"))?;

    // `send_request` 只接请求头，body 要通过返回的 `SendStream` 单独写。
    let (response_future, mut request_body) = sender
        .send_request(request, body.is_empty())
        .map_err(|error| anyhow!("发送 HTTP/2 请求失败: {error}"))?;
    if !body.is_empty() {
        request_body
            .send_data(body.clone(), true)
            .map_err(|error| anyhow!("写入 HTTP/2 请求体失败: {error}"))?;
    }
    let response = response_future
        .await
        .map_err(|error| anyhow!("读取 HTTP/2 响应头失败: {error}"))?;
    let head_ms = started.elapsed().as_millis();
    let status = response.status();

    let (head, mut incoming) = response.into_parts();
    let mut collected = Vec::new();
    let mut truncated = false;
    loop {
        match timeout(BODY_IDLE_TIMEOUT, incoming.data()).await {
            Ok(Some(Ok(chunk))) => collected.extend_from_slice(&chunk),
            Ok(Some(Err(error))) => return Err(anyhow!("读取 HTTP/2 响应体失败: {error}")),
            Ok(None) => break,
            Err(_) => {
                truncated = true;
                break;
            }
        }
    }
    tracing::info!(
        "[challenge] {} {} -> {} tcp={tcp_ms}ms tls={tls_ms}ms head={head_ms}ms body={}B total={}ms reused={reused}{}",
        parts.method,
        parts.uri.path(),
        status.as_u16(),
        collected.len(),
        started.elapsed().as_millis(),
        if truncated { " 响应体被截断" } else { "" }
    );

    let mut builder = Response::builder().status(head.status);
    for (name, value) in head.headers.iter() {
        if matches!(
            name.as_str(),
            "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding"
        ) {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(ProxyBody::full(collected))
        .map_err(|error| anyhow!("构造响应失败: {error}"))
}

/// 把底层错误归到已有的失败分类里，好让 IP 评分与状态页沿用同一套标签。
fn classify(error: &anyhow::Error) -> FailureReason {
    let text = format!("{error:#}");
    if text.contains("证书") || text.contains("certificate") {
        FailureReason::CertInvalid
    } else if text.contains("Tcp") || text.contains("连接") {
        FailureReason::TcpUnreachable
    } else {
        FailureReason::TlsError
    }
}
