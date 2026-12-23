# Lanvia（岚渡）

![Lanvia 图标](assets/App/Lanvia.iconset/icon_32x32@2x.png)

Apple Silicon 原生 macOS 网络客户端（SwiftUI + Go 独立内核），在一个简洁的原生界面里统一协同**国外网站、国内网站、局域网 / 内网、公司网络（企业 VPN）**四路流量。支持 Clash 订阅与本机规则智能分流、EasyConnect / WireGuard 企业 VPN、**系统代理**与 **TUN** 双模独立或同时接管，零遥测、无后台上传。

**[下载 macOS ARM64 安装包（v0.12.1）](https://github.com/sayrain/lanvia/releases/download/v0.12.1/Lanvia-0.12.1-arm64.dmg)**　·　[版本说明与校验值](https://github.com/sayrain/lanvia/releases/tag/v0.12.1)　·　[更新记录](CHANGELOG.md)

> 适用于 macOS 15 及以上的 Apple Silicon Mac，采用专属固定代码签名证书（`Lanvia Code Signing`，未接入 Apple Developer ID 公证）。首次在应用内完成一次证书信任与后台网络服务安装后，日常开关、凭据访问与后续版本自动升级均无需重复弹窗。

---

## 界面预览

| 总览（浅色） | 总览（深色） |
| :---: | :---: |
| ![总览浅色](docs/gallery/frames/full-overview.png) | ![总览深色](docs/gallery/frames/dark-overview.png) |

| 代理与策略 | 企业 VPN |
| :---: | :---: |
| ![代理与策略](docs/gallery/frames/full-proxy.png) | ![企业 VPN](docs/gallery/frames/vpn-connected.png) |

| 多订阅管理 | 分流规则 |
| :---: | :---: |
| ![订阅管理](docs/gallery/frames/full-subscriptions.png) | ![分流规则](docs/gallery/frames/full-rules.png) |

| 原生菜单栏 | 动态口令认证浮窗 |
| :---: | :---: |
| <img src="docs/gallery/frames/panel.png" alt="原生菜单栏" width="280"> | <img src="docs/gallery/frames/otp.png" alt="动态口令认证浮窗" width="320"> |

更多浅/深色、弹窗及 80%–150% 缩放截图见离线画廊 [docs/gallery/index.html](docs/gallery/index.html)。

---

## 核心特性

- **四路网络协同与原生体验**：国外、国内、局域网与企业 VPN 四路独立语义色标与离线国家/地区旗帜图标；侧边栏与菜单栏三端联动浅色 / 深色外观，全应用（主窗口、全部弹窗、认证浮窗与菜单栏）支持 **80%–150%** 等比缩放；菜单栏提供旗舰级 macOS 原生菜单与磨砂控制中心双样式。
- **系统代理与 TUN 双模免密接管**：安装一次系统级后台网络服务（`/Library/PrivilegedHelperTools` + `/Library/LaunchDaemons`）后，系统代理与 TUN 均支持免密秒切且可并行开启；未安装服务时也可通过独立守护进程单独启用系统代理。
- **Wi-Fi 登录与暂停**　使用代理或 VPN 时，连续两次检测到需要网页登录或无法联网会自动暂停。可从菜单栏打开登录页，登录后手动恢复。暂停期间其他应用可能直接联网。详见[操作说明](docs/USAGE.md#wi-fi-需要登录或无法联网)。
- **防断网自愈与安全恢复**：退出应用（`⌘Q`）前自动排空释放代理与 TUN；后台服务异常重启或恢复失败时结合持久化与运行态配置准确区分五种恢复结果，保留原端口保活监听防止断网，清理失败时自动按原端口恢复监听，绝不覆盖第三方代理或 PAC 设置。
- **企业 VPN 协同与凭据保护**：原生支持 EasyConnect（无验证码、动态口令、短信验证码及冷却重发）与单对端 WireGuard（完整语法与密钥语义校验）；已连 VPN 时支持热切 TUN 不掉线；凭据仅在当前认证成功后原子落盘，重新认证失败时完整保留原有有效密码。
- **防泄漏与 IPv4 出口锁定**：TUN 模式通过 Fake-IP 隔离公网 DNS 查询，逻辑首位为代理节点时阻止 UDP 滑落至后置 `DIRECT`；默认关闭代理 IPv6，通过 TCP 53 + DoH 443 并发竞速锁定代理出口 IPv4 目标地址族，避免双栈环境出口频繁漂移。
- **本机加密存储与可验证自动更新**：配置、流量统计与记住的 VPN 凭据使用本机 `0600` 主密钥与 HKDF 独立派生密钥 AES-256-GCM 加密存储（告别升级钥匙串弹窗），支持 Argon2id 加密备份与一键回滚；内置 CryptoKit Ed25519 自动更新，核对完整文件树、固定叶证书指纹与 `CDHash`。

---

## 导航与快捷键

| 导航入口 | 说明 |
|---|---|
| **总览** | 四路网络协同卡片、快捷出口切换、模式与接管开关、实时速率曲线与订阅概览 |
| **代理与策略** | 节点网格/列表与策略组管理，支持首跳握手与严格 HTTP 204 端到端测速 |
| **企业 VPN** | EasyConnect / WireGuard 配置、隧道状态、局域网与公司网络范围协同 |
| **订阅** | 双列订阅卡片、一键互斥切换、拖放/HTTPS 预览与 `skip-cert-verify` 风险校验 |
| **分流规则** | 本机规则（含 `PROCESS-PATH` 精确路径匹配）、策略冲突预览与离线匹配测试 |
| **网络活动** | 实时连接（支持一键断开全部）、流量统计与脱敏日志诊断 |
| **设置** | 自动更新、证书信任、外观与缩放、菜单栏样式、后台服务、代理恢复与加密备份 |

常用快捷键：`⌘1`–`⌘9` 切换页面 · `⇧⌘C` 复制终端代理命令 · `⌘+` / `⌘−` / `⌘0` 等比缩放 · `⌘F` 页内搜索 · `⌘,` 设置 · `⌘W` 隐入菜单栏 · `⌘Q` 退出并释放接管 · `⌃⌥⌘L` 全局呼出（可选）。

---

## 安装与升级

1. **安装**：打开 `Lanvia-0.12.1-arm64.dmg`，将 **Lanvia.app** 拖入「应用程序」（或 `~/Applications`）后启动，请勿直接从只读镜像运行。校验方式见[安装、升级与卸载](docs/INSTALL.md)。
2. **首次授权（仅需一次）**：
   - 在「设置 → 通用 → 应用签名证书」完成一次证书信任（仅限 `codeSign` 代码签名策略）。
   - 在「设置 → 网络接管」点击「设置服务…」完成一次系统级后台网络服务安装，后续开关与升级免重复授权。
3. **升级**：已安装 `0.10.3` 及以上版本可直接在应用内自动更新至 `0.12.1`；更早版本请下载本版 DMG 覆盖安装一次。详见[应用更新与重启](docs/UPDATES.md)。
4. **卸载**：在「设置 → 网络接管」选择「移除网络服务…」，退出应用后移入废纸篓即可（默认保留本地配置与凭据）。

---

## 文档与源码构建

| 主题 | 文档 |
|---|---|
| 使用与版本 | [更新记录](CHANGELOG.md) · [使用方法](docs/USAGE.md) · [验收记录](docs/TEST-REPORT.md) · [六阶段记录](docs/PLAN.md) |
| 安装与发布 | [安装、升级与卸载](docs/INSTALL.md) · [应用更新与重启](docs/UPDATES.md) · [发布前检查](docs/RELEASE-CHECKLIST.md) |
| 安全与架构 | [安全、隐私与通信清单](docs/SECURITY.md) · [架构及协议差异](docs/ARCHITECTURE.md) · [只读源码审查](docs/REFERENCE-AUDIT.md) |
| 开源与开发 | [开发、离线构建与测试](docs/DEVELOPMENT.md) · [来源说明](THIRD_PARTY.md) · [第三方声明](docs/ThirdPartyNotices.txt) · [SBOM](docs/SBOM.cdx.json) |

从源码构建请运行 `make deps && make GOPROXY=off build`，详见[开发与构建说明](docs/DEVELOPMENT.md)。

应用代码按 [GPL-3.0-only](LICENSE) 开源；第三方模块、Google Sans 字体与地理规则数据遵循各自许可。本项目为独立实现，与其他客户端及 VPN 厂商无官方关系。
