//! [fork] 用 BoringSSL 摆出可复现的 TLS 指纹，并支持真 ECH。
//!
//! rustls 做不到的几件事：发 GREASE、打乱扩展顺序、自定义曲线清单、把服务端
//! 下发的 ECHConfigList 真的塞进 ClientHello。Cloudflare 的 Bot Management
//! 恰好同时看这几点，所以挑战站点单独走这条路径，普通站点继续用 rustls。

use anyhow::{anyhow, Result};
use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, Ssl, SslConnector, SslConnectorBuilder,
    SslMethod, SslVerifyMode, SslVersion,
};
use foreign_types::ForeignType;
use tokio::net::TcpStream;
use tokio_boring::SslStream;

// boring 的 Rust 绑定没有暴露 ALPS 开关，但 BoringSSL 自己导出的是普通 C 符号，
// 直接声明一下就能调（Cloudflare 的 PQ 补丁里 `alps_use_new_codepoint` 默认就是新码点）。
// 不这么做的话，ClientHello 里就少了 `application_settings`(0x44cd) —— 那是 Chrome
// 独有的扩展，也是"声称 Chrome 却不发 ALPS"最容易被 bot 判定抓住的地方。
#[cfg(not(target_os = "android"))]
extern "C" {
    // BoringSSL 的 ALPS 入口是 per-SSL 的 `SSL_add_application_settings`，
    // 不是 `SSL_CTX_set_alps_*`（后者在 v5.6.1 里根本不存在，链接会报 LNK2019）。
    fn SSL_add_application_settings(
        ssl: *mut std::ffi::c_void,
        proto: *const u8,
        proto_len: usize,
        settings: *const u8,
        settings_len: usize,
    ) -> std::os::raw::c_int;
}

/// 一组可以原样复现的 TLS 指纹参数。
///
/// 密码套件与签名算法刻意留空：BoringSSL 的默认顺序就是 Chrome 的顺序，
/// 手写反而容易写出一份「看起来像 Chrome、实际上多了两个套件」的指纹。
#[derive(Clone, Copy, Debug)]
pub struct TlsProfile {
    /// 是否在扩展/套件/曲线里插入 GREASE 值。Chrome 默认开。
    pub grease: bool,
    /// 是否让 BoringSSL 打乱扩展顺序。
    ///
    /// **Chrome 不开**：本机 Chromium 157 连抓两次，扩展顺序完全一致
    /// （`18,13,35,65037,17613,GREASE,43,16,11,0,51,27,65281,10,5,23,45`），
    /// 只有 GREASE 的随机值在变。开着 permute 反而把自己打乱成一份没有浏览器
    /// 会发出的顺序 —— 这是之前 JA3 一直对不上的最大单项差异。
    pub permute_extensions: bool,
    /// 密码套件，`set_cipher_list` 语法，顺序即发送顺序。
    pub ciphers: &'static str,
    /// 支持的命名组，`set_curves_list` 语法。
    pub curves: &'static str,
}

/// Chrome 149 用的一组值。
/// Chrome 157 抓包实测的 15 个套件（顺序即发送顺序）。
///
/// BoringSSL 默认会多发几个（DES/RC4 时代的遗留与 TLS1.3 的组合），
/// 18 个 vs Chrome 的 15 个本身就是一个可被指纹识别的差异。
/// GREASE 套件由 `set_grease_enabled` 负责，不写在这里。
const CHROME_CIPHERS: &str = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

/// Chrome 交给 ALPS 的那份 h2 SETTINGS（完整的 SETTINGS 帧，含 9 字节帧头）。
///
/// 头：length=0x18, type=0x04(SETTINGS), flags=0, stream=0
/// 负载：HEADER_TABLE_SIZE=65536 / ENABLE_PUSH=0 / INITIAL_WINDOW_SIZE=6291456 /
///       MAX_HEADER_LIST_SIZE=262144
const CHROME_H2_SETTINGS: [u8; 33] = [
    0x00, 0x00, 0x18, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, //
    0x00, 0x02, 0x00, 0x00, 0x00, 0x00, //
    0x00, 0x04, 0x00, 0x60, 0x00, 0x00, //
    0x00, 0x06, 0x00, 0x04, 0x00, 0x00, //
];

pub fn chrome() -> TlsProfile {
    TlsProfile {
        grease: true,
        // 关掉：扩展顺序本身就是指纹的一部分（见字段注释）。
        permute_extensions: false,
        // Chrome 131 起默认启用混合密钥交换，149 的首选组就是 X25519MLKEM768。
        // 只声明 Chrome 的 UA 却不发这个组，Cloudflare 会直接挂起连接 —— 实测
        // 请求里一带上 sec-fetch-*，二十秒内一个字节都不回。
        ciphers: CHROME_CIPHERS,
        curves: "X25519MLKEM768:X25519:P-256:P-384",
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

/// 只实现解压方向的 zlib 证书压缩（RFC 8879）。
///
/// 客户端只可能收到服务器压缩后的证书，所以压缩方向没有意义；而 BoringSSL 在
/// `cert_compression_add_clienthello` 里会跳过 `decompress == nullptr` 的算法，
/// 声明发扩展就必须真能解压，否则服务器一发压缩证书握手就碎。
struct ZlibCertDecompressor;

impl CertificateCompressor for ZlibCertDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: std::io::Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        let plain = miniz_oxide::inflate::decompress_to_vec_zlib(input)
            .map_err(|error| std::io::Error::other(format!("证书 zlib 解压失败: {error:?}")))?;
        output.write_all(&plain)
    }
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
        .set_cipher_list(profile.ciphers)
        .map_err(|error| anyhow!("设置密码套件失败: {error}"))?;
    // Chrome 157 的 ClientHello 里这两个扩展都在（18 = sct，5 = status_request）。
    builder.enable_signed_cert_timestamps();
    builder.enable_ocsp_stapling();
    // Chrome 还发 compress_certificate(27)。JA4 的扩展计数把这一项算进去：
    // 15 个套件 + 17 个扩展 = `t13d1516h2`（GREASE 已被过滤），少这一项就成了
    // `t13d1515h2`，一眼就能和真 Chrome 区分开。
    builder
        .add_certificate_compression_algorithm(ZlibCertDecompressor)
        .map_err(|error| anyhow!("注册证书压缩算法失败: {error}"))?;
    // 组名在不同 BoringSSL 版本间变过（X25519MLKEM768 / X25519Kyber768Draft00），
    // 认不出来就退回纯经典组，别让整条链路因为一个名字直接失败。
    if let Err(error) = builder.set_curves_list(profile.curves) {
        tracing::warn!(
            "[challenge] 曲线列表 {} 不被接受（{error}），回退到 X25519:P-256:P-384",
            profile.curves
        );
        builder
            .set_curves_list("X25519:P-256:P-384")
            .map_err(|error| anyhow!("设置曲线清单失败: {error}"))?;
    }
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|error| anyhow!("设置最低 TLS 版本失败: {error}"))?;

    if !alpn.is_empty() {
        let wire = alpn_wire(alpn);
        builder
            .set_alpn_protos(&wire)
            .map_err(|error| anyhow!("设置 ALPN 失败: {error}"))?;
    }

    if verify {
        install_system_roots(&mut builder)?;
    } else {
        builder.set_verify(SslVerifyMode::NONE);
    }

    Ok(builder.build())
}

/// BoringSSL 不带任何根证书，`SslConnector::builder` 也不会去读系统存储。
/// 不装根时握手会停在 `unable to get local issuer certificate`——ECH 明明
/// 握手成功了，却因为没根而被判成 CertInvalid。
/// 系统根证书的 DER 缓存。
///
/// 原来每次握手都重新枚举 200 多张证书（`CertOpenStore` + `CertEnumCertificatesInStore`
/// + `X509::from_der`），并发请求时这段能明显拖住握手——日志里每个请求都刷一行
/// 「已载入 N 张」本身就是信号。证书存储在一次运行期内几乎不变，枚举一次就够。
#[cfg(windows)]
fn system_root_der() -> Result<&'static [Vec<u8>]> {
    use std::ffi::c_void;
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertOpenStore, CERT_CONTEXT,
        CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE,
    };

    static CACHE: std::sync::OnceLock<std::result::Result<Vec<Vec<u8>>, String>> =
        std::sync::OnceLock::new();

    let cached = CACHE.get_or_init(|| {
        let mut ders: Vec<Vec<u8>> = Vec::new();
        // 机器级与用户级都读：有的环境（受限账号、CI runner）只有其中一边有根证书。
        for flags in [
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            CERT_SYSTEM_STORE_CURRENT_USER,
        ] {
            for name in ["ROOT\0", "CA\0"] {
                let wide: Vec<u16> = name.encode_utf16().collect();
                let handle = unsafe {
                    CertOpenStore(
                        CERT_STORE_PROV_SYSTEM_W,
                        0,
                        0,
                        flags,
                        wide.as_ptr() as *const c_void,
                    )
                };
                if handle.is_null() {
                    continue;
                }
                let mut current: *const CERT_CONTEXT = std::ptr::null();
                loop {
                    current = unsafe { CertEnumCertificatesInStore(handle, current) };
                    if current.is_null() {
                        break;
                    }
                    let context = unsafe { &*current };
                    let der = unsafe {
                        std::slice::from_raw_parts(
                            context.pbCertEncoded,
                            context.cbCertEncoded as usize,
                        )
                    };
                    ders.push(der.to_vec());
                }
                unsafe { CertCloseStore(handle, 0) };
            }
        }
        tracing::info!(
            "[challenge] 已载入 {} 张系统证书作为上游信任锚（本次运行只枚举一次）",
            ders.len()
        );
        if ders.is_empty() {
            return Err("系统证书存储里没有可用的根证书".to_string());
        }
        Ok(ders)
    });

    match cached {
        Ok(ders) => Ok(ders.as_slice()),
        Err(error) => Err(anyhow!("{error}")),
    }
}

#[cfg(windows)]
fn install_system_roots(builder: &mut SslConnectorBuilder) -> Result<()> {
    use boring::x509::store::X509StoreBuilder;
    use boring::x509::X509;

    let mut store = X509StoreBuilder::new()?;
    let mut skipped = 0usize;
    for der in system_root_der()? {
        match X509::from_der(der) {
            Ok(cert) => {
                if store.add_cert(cert).is_err() {
                    skipped += 1;
                }
            }
            Err(_) => skipped += 1,
        }
    }
    if skipped > 0 {
        tracing::debug!("[challenge] 跳过 {skipped} 张重复或无法解析的根证书");
    }
    builder.set_verify_cert_store(store.build())?;
    builder.set_verify(SslVerifyMode::PEER);
    Ok(())
}

#[cfg(not(windows))]
fn install_system_roots(builder: &mut SslConnectorBuilder) -> Result<()> {
    builder.set_default_verify_paths()?;
    builder.set_verify(SslVerifyMode::PEER);
    Ok(())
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

    #[cfg(not(target_os = "android"))]
    unsafe {
        let added = SSL_add_application_settings(
            ssl.as_ptr().cast(),
            b"h2".as_ptr(),
            2,
            CHROME_H2_SETTINGS.as_ptr(),
            CHROME_H2_SETTINGS.len(),
        );
        if added != 1 {
            tracing::debug!("[challenge] 这个 ALPN 不支持 ALPS，跳过 application_settings 扩展");
        }
    }

    tokio_boring::SslStreamBuilder::new(ssl, stream)
        .connect()
        .await
        .map_err(|error| anyhow!("BoringSSL 握手失败: {error}"))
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
        let connector =
            connector(chrome(), &[b"h2", b"http/1.1"], true).expect("BoringSSL 应该接受这组参数");
        let _ = connector;
    }

    #[test]
    fn ech_config_list_is_accepted_on_the_ssl() {
        // 真实的 Cloudflare ECHConfigList（public_name = cloudflare-ech.com），
        // 直接从 https://config.steam302.xyz 那条链路实测拿到，71 字节。
        // 用它而不是随手拼的垃圾字节：BoringSSL 会校验版本、KEM 与套件组合，
        // 随手拼的必然被拒，测了等于没测。
        const ECH_CONFIG_LIST: &[u8] = &[
            0x00, 0x45, 0xfe, 0x0d, 0x00, 0x41, 0x33, 0x00, 0x20, 0x00, 0x20, 0x10, 0xd3, 0x89,
            0x10, 0x17, 0xc4, 0xad, 0xff, 0x67, 0xe5, 0xf0, 0xf7, 0xd1, 0x10, 0x96, 0xef, 0xfb,
            0x69, 0x04, 0xa5, 0x22, 0xba, 0xc2, 0xdb, 0x1c, 0x70, 0xaf, 0x1e, 0xc5, 0x3c, 0xb0,
            0x72, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 0x12, 0x63, 0x6c, 0x6f, 0x75, 0x64,
            0x66, 0x6c, 0x61, 0x72, 0x65, 0x2d, 0x65, 0x63, 0x68, 0x2e, 0x63, 0x6f, 0x6d, 0x00,
            0x00,
        ];

        let connector = connector(chrome(), &[b"h2"], false).expect("connector");
        let config = connector.configure().expect("configure");
        let mut ssl = config.into_ssl("example.com").expect("into_ssl");
        assert!(
            ssl.set_ech_config_list(ECH_CONFIG_LIST).is_ok(),
            "BoringSSL 应该接受真实的 ECHConfigList"
        );
    }
}
