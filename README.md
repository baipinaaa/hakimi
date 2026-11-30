社区交流：[linux.do](https://linux.do)

<p align="center">
  <img src="crates/hakimi-ui/assets/app-icon.png" width="128" height="128" alt="hakimi">
</p>

<h1 align="center">hakimi</h1>

## 这是什么

hakimi 运行在本机，优化已启用站点的连接，让它们在国内不需要中转服务器的情况下直连

它的工作前提是信任一个本地证书：站点在 TLS 层被识别和干扰时，只有本地终结 TLS 才能改写握手参数；证书装一次长期有效，不用了可以随时卸载并撤销信任

```
浏览器 / 应用
   │  PAC、固定代理或 VPN
   ▼
 hakimi
   ├─ 已启用站点 ──> 本地终结 TLS
   │                   └─ 选路：直连 / ECH / 伪装 SNI ──> 上游连接池 ──> 真实站点
   └─ 其他站点 ──> 原样转发，不碰 TLS（用 PAC 时直接直连，不经过 hakimi）
```

## 功能

- 内置 21 个站点组（GitHub、Pixiv、Hugging Face、Steam、LINUX DO、Docker Hub、NPM、PyPI、Discord、Twitch、MEGA、公共 CDN、X、Google、Gmail、Chrome 应用商店、E-Hentai、Hitomi、Hanime、AO3、Poipiku），也可以自己添加，域名和线路都能改
- 线路默认自动，直连、ECH、伪装 SNI 同时试，哪个先通就用哪个
- IP 选择：按实测延迟排序，快的优先、失败的降权，记忆上次可用的地址
- 在用的线路定期与备选地址复测，保持最优 IP 连接
- DoH、IP 目录、镜像列表都已内置，到手即用
- DoH 端点自动排序，慢就并行补一个，多端点答案合并，过期答案先用后刷新
- GitHub 下载：release 文件走镜像，并按分块并行下载
- TCP 中继：给 cloudflared tunnel 这类不走代理的客户端用，国内打隧道时可以避开干扰（试验性，默认关闭）
- 并发连接：默认对 GitHub、Pixiv 的资源走 h1 独立并发连接，JS 这类小文件更快加载；可以在配置页添加或移除并发站点
- HTTP/2 多路复用，半死连接自动进恢复池重试
- 启动时预热已启用域名，首次访问不用等冷路由

## 快速开始

### 桌面

启动后按引导走完，之后正常访问已启用站点即可，证书安装和系统代理都会在引导里自动完成

发布出来的 `hakimi.exe` 可以在构建时自动做代码签名，需要哪些 secret、没证书时怎么做自签名，见 [docs/windows-signing.md](docs/windows-signing.md)

### Android

推荐 Android 13 及以上，用 VPN 模式自动接管流量。Android 13 以下没有「排除所有流量」的系统接口，VPN 模式只能配合「接管范围 → 只接管」使用：所选应用的流量全部进入隧道，除系统代理外没有出口，其余应用不受影响。如果不想选应用，就用本地代理模式，手动把 Wi-Fi 代理指向 `127.0.0.1:8443`

装好后先导出 CA，导入系统「用户凭据」，浏览器推荐 Via，它可以关掉证书警告

### Linux

本 fork 只保留桌面壳（Windows 优先）与 Android，不再附带 CLI 版本，也没有 systemd unit。
需要命令行模式时，请用上游 [NLick47/hakimi](https://github.com/NLick47/hakimi) 的 `hakimi-cli`。

## 配置

配置文件是数据目录下的 `config.json`，只保存改动过的值，未改动的项跟随程序默认值：

| 段 | 说明 |
| --- | --- |
| `doh` | DoH 主/备端点与自定义端点 |
| `catalogs` | IP 目录与 DoH 目录的远程源、镜像、超时 |
| `proxy` | 接管方式（PAC、本地 HTTP 代理或关闭）、端口、绑定地址、是否写入系统代理 |
| `groups` | 各站点的域名与线路，可在界面中增删 |
| `advanced` | 调优项：下载分块、独立连接的站点、TCP 中继、候选超时、plan 缓存时长等 |

每个域名都可以单独设线路，默认自动：直连、ECH、伪装 SNI 同时尝试，哪个先通就用哪个，成功的线路会被记住

## 已知限制

- 效果取决于地区运营商，限制严格时部分站点不保证完全可用
- 只对已启用站点做终结和选路，其他站点原样透传，不加速
- 只处理 TCP 流量，UDP 流量不接管；站点响应里的 `alt-svc` 会被抹掉，让浏览器留在 TCP 上
- **尾点 SNI（`host.`）目前发不出去**：`rustls-pki-types` 在构造 `DnsName` 时会把尾部根标签裁掉，只有再打一个 pki-types 补丁才能真正按 `host.` 发出 SNI。相关测试已标 `#[ignore]`，等补丁落地再打开

## 隐私与数据

- 终结 TLS 是工作前提：已启用站点的 TLS 内容对本机进程可见
- 数据只保存在本地，不上传，日志不包含完整 URL

## 许可

MIT，见 [LICENSE](LICENSE)
