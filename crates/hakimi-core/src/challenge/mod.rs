//! [fork] 挑战站点用的「拟真客户端」。
//!
//! 普通站点继续走 `hyper` + `rustls`：那条路上的连接复用、池化、健康度都已经
//! 调好，换掉不划算。Cloudflare 的 Bot Management 会同时看 TLS 与 HTTP/2 两层
//! 指纹，而 rustls 既没有 GREASE 也没有扩展乱序，`h2` 上游又固定了 SETTINGS 与
//! 伪头顺序，两边都拼不出 Chrome 的样子 —— 所以只有命中了挑战规则的站点才切到
//! 这里这套 BoringSSL + 可配置 h2。

pub mod forward;
pub mod h2;
pub mod tls;

pub use h2::{
    CHROME_CONNECTION_WINDOW, CHROME_PSEUDO_ORDER, CHROME_SETTINGS_ORDER, CHROME_SETTING_VALUES,
};
pub use tls::{chrome, TlsProfile};
