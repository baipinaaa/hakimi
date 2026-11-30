//! [fork] 用 BoringSSL 摆出可复现的 TLS 指纹，并支持真 ECH。
//!
//! rustls 做不到的几件事：发 GREASE、打乱扩展顺序、自定义曲线清单、把服务端
//! 下发的 ECHConfigList 真的塞进 ClientHello。Cloudflare 的 Bot Management
//! 恰好同时看这几点，所以挑战站点单独走这条路径，普通站点继续用 rustls。

use anyhow::{anyhow, Result};
use boring::ssl::{Ssl, SslConnector, SslMethod, SslVerifyMode, SslVersion};
use std::pin::Pin;
use tokio::net::TcpStream;
use tokio_boring::SslStream;

/// 一组可以原样复现的 TLS 指纹参数。
///
/// 密码套件与签名算法刻意留空：BoringSSL 的默认顺序就是 Chrome 的顺序，
/// 手写反而容易写出一份「看起来像 Chrome、实际上多了两个套件」的指纹。
#[derive(Clone, Copy, Debug)]
pub struct TlsProfile {
    /// 是否在扩展/套件/曲线里插入 GREASE 值。Chrome 默认开。
    pub grease: bool,
    /// 是否让 BoringSSL 打乱扩展顺序。Chrome 默认开。
    pub permute_extensions: bool,
    /// 支持的命名组，`set_curves_list` 语法。
    pub curves: &'static str,
}

/// Chrome 149 用的一组值。
pub fn chrome() -> TlsProfile {
    TlsProfile {
        grease: true,
        permute_extensions: true,
        // Chrome 还会带 P-521 与 X25519MLKEM768；后者需要更新的 BoringSSL，
        // 这里保持与 akamai 记录一致的前三组即可。
        curves: "X25519:P-256:P-384",
    }
}

/// 把 ALPN 列表编码成 BoringSSL 要的 wire 格式（每项前一个长度字节）。
fn alpn_wire(protos: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(protos.iter().map(|p| p.len() + 1).sum());
    for proto in protos {
        debug_assert!(proto.len() <= u8::MAX as usize, "ALPN id 过长");
        out.push(proto.len() as u8);
        out.extend_from_slice(proto);
    }
    out
}

/// 构造一个带指纹的 `SslConnector`。
///
/// ECHConfigList 不在这里设：BoringSSL 的 `set_ech_config_list` 是 per-SSL 的，
/// 要等 `into_ssl()` 拿到具体的 `Ssl` 之后才能真正填进去，见 [`connect`]。
pub fn connector(profile: TlsProfile, alpn: &[&[u8]], verify: bool) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|error| anyhow!("初始化 BoringSSL 失败: {error}"))?;

    builder.set_grease_enabled(profile.grease);
    builder.set_permute_extensions(profile.permute_extensions);
    builder
        .set_curves_list(profile.curves)
        .map_err(|error| anyhow!("设置曲线清单失败: {error}"))?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|error| anyhow!("设置最低 TLS 版本失败: {error}"))?;

    if !alpn.is_empty() {
        let wire = alpn_wire(alpn);
        builder
            .set_alpn_protos(&wire)
            .map_err(|error| anyhow!("设置 ALPN 失败: {error}"))?;
    }

    if !verify {
        builder.set_verify(SslVerifyMode::NONE);
    }

    Ok(builder.build())
}

/// 在已经连通的 TCP 上做一次带指纹（可选 ECH）的 TLS 握手。
pub async fn connect(
    stream: TcpStream,
    domain: &str,
    profile: TlsProfile,
    ech: Option<&[u8]>,
    alpn: &[&[u8]],
    verify: bool,
) -> Result<SslStream<TcpStream>> {
    let connector = connector(profile, alpn, verify)?;
    let config = connector
        .configure()
        .map_err(|error| anyhow!("准备 BoringSSL 连接失败: {error}"))?;
    let mut ssl: Ssl = config
        .into_ssl(domain)
        .map_err(|error| anyhow!("构造 SSL 对象失败: {error}"))?;

    if let Some(list) = ech {
        ssl.set_ech_config_list(list)
            .map_err(|error| anyhow!("设置 ECHConfigList 失败: {error}"))?;
    }

    let mut stream = SslStream::new(ssl, stream)
        .map_err(|error| anyhow!("创建 TLS 流失败: {error}"))?;
    Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|error| anyhow!("BoringSSL 握手失败: {error}"))?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_list_is_length_prefixed() {
        assert_eq!(
            alpn_wire(&[b"h2", b"http/1.1"]),
            vec![2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']
        );
    }

    #[test]
    fn chrome_profile_builds_a_connector() {
        let connector = connector(chrome(), &[b"h2", b"http/1.1"], true)
            .expect("BoringSSL 应该接受这组参数");
        let _ = connector;
    }

    #[test]
    fn ech_config_list_is_accepted_on_the_ssl() {
        // 结构合法但内容随机的 ECHConfigList：BoringSSL 只做长度与版本校验，
        // 接受说明「connector → into_ssl → set_ech_config_list」这条链是通的。
        let mut list = vec![0xfe, 0x0d, 0x00, 0x20];
        list.extend(std::iter::repeat_n(0u8, 32));
        let mut framed = Vec::with_capacity(list.len() + 4);
        framed.extend_from_slice(&[0x00, 0x00]);
        framed.extend_from_slice(&(list.len() as u16).to_be_bytes());
        framed.extend_from_slice(&list);

        let connector = connector(chrome(), &[b"h2"], false).expect("connector");
        let config = connector.configure().expect("configure");
        let mut ssl = config.into_ssl("example.com").expect("into_ssl");
        assert!(ssl.set_ech_config_list(&framed).is_ok());
    }
}
