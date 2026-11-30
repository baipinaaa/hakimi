//! [fork] HTTP/2 指纹：akamai 特征里的 SETTINGS 顺序、初始窗口与伪头顺序。
//!
//! Cloudflare 的 Bot Management 把这两项算进 h2 指纹。`h2` 上游固定按声明
//! 顺序发 SETTINGS、按 method→scheme→authority→path 发伪头，与 Chrome 不同；
//! `0x676e67/http2` 把两处都做成可配置，这里给出 Chrome 的那一组取值，顺序
//! 本身就是指纹，改动前先对照 `tls.peet.ws` 的 akamai 段。

// `frame` 模块在默认 feature 下是私有的，`client` 把它重新导出了。
use http2::client::{PseudoId, PseudoOrder, SettingId, SettingsOrder};

/// Chrome 依次发送的四项 SETTINGS。顺序是指纹的一部分，不要重排。
pub const CHROME_SETTINGS_ORDER: [SettingId; 4] = [
    SettingId::HeaderTableSize,
    SettingId::EnablePush,
    SettingId::InitialWindowSize,
    SettingId::MaxHeaderListSize,
];

/// 与 [`CHROME_SETTINGS_ORDER`] 一一对应的取值。
/// akamai 记作 `1:65536;2:0;4:6291456;6:262144`。
pub const CHROME_SETTING_VALUES: [u32; 4] = [65_536, 0, 6_291_456, 262_144];

/// 连接级 WINDOW_UPDATE 增量，akamai 指纹的第三段（`… |15663105| …`）。
pub const CHROME_CONNECTION_WINDOW: u32 = 15_663_105;

/// Chrome 的伪头顺序：method → authority → scheme → path（akamai 记作 `m,a,s,p`）。
pub const CHROME_PSEUDO_ORDER: [PseudoId; 4] = [
    PseudoId::Method,
    PseudoId::Authority,
    PseudoId::Scheme,
    PseudoId::Path,
];

/// 按 [`CHROME_SETTINGS_ORDER`] 组装 builder 需要的顺序对象。
pub fn settings_order() -> SettingsOrder {
    SettingsOrder::builder()
        .extend(CHROME_SETTINGS_ORDER)
        .build()
}

/// 按 [`CHROME_PSEUDO_ORDER`] 组装伪头顺序。
pub fn pseudo_order() -> PseudoOrder {
    PseudoOrder::builder()
        .extend(CHROME_PSEUDO_ORDER)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_frame_keeps_the_chrome_order_and_values() {
        assert_eq!(
            CHROME_SETTINGS_ORDER,
            [
                SettingId::HeaderTableSize,
                SettingId::EnablePush,
                SettingId::InitialWindowSize,
                SettingId::MaxHeaderListSize,
            ],
            "SETTINGS 顺序就是指纹，重排会立刻被识别"
        );
        assert_eq!(CHROME_SETTING_VALUES, [65_536, 0, 6_291_456, 262_144]);
        assert_eq!(CHROME_CONNECTION_WINDOW, 15_663_105);
    }

    #[test]
    fn pseudo_headers_follow_chrome() {
        assert_eq!(
            CHROME_PSEUDO_ORDER,
            [
                PseudoId::Method,
                PseudoId::Authority,
                PseudoId::Scheme,
                PseudoId::Path,
            ]
        );
    }

    #[test]
    fn builders_accept_the_profiles() {
        // 顺序对象是 opaque 的，能构造出来且不 panic 就说明常量都是合法枚举。
        let _ = settings_order();
        let _ = pseudo_order();
    }
}
