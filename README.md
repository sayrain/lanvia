# Lanvia（岚渡）

![Lanvia 图标](assets/App/Lanvia.iconset/icon_32x32@2x.png)

Apple Silicon 原生 macOS 网络客户端（SwiftUI + Go 独立内核），在一个简洁克制的原生界面里统一协同**国外网站、国内网站、局域网 / 内网、公司网络（企业 VPN）**四路流量。支持 Clash 订阅与本机规则智能分流、EasyConnect / WireGuard 企业 VPN、**系统代理**与 **TUN** 双模独立或并行接管，零遥测、无后台上传。

**[下载 macOS ARM64 安装包（v0.13.0）](https://github.com/sayrain/lanvia/releases/download/v0.13.0/Lanvia-0.13.0-arm64.dmg)**　·　[版本说明与校验值](https://github.com/sayrain/lanvia/releases/tag/v0.13.0)　·　[更新记录](CHANGELOG.md)

> 适用于 macOS 15 及以上的 Apple Silicon Mac，采用专属固定代码签名证书（`Lanvia Code Signing`，未接入 Apple Developer ID 公证）。首次在应用内完成一次证书信任与后台网络服务安装后，日常开关、凭据访问与后续版本更新（含后台服务同步更新）均无需重复弹窗。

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

- **统一原生视觉与精简菜单栏**：全应用采用统一的 Apple 原生 SF Symbols 矢量符号与通透柔浅圆角徽章，主窗口、弹窗与菜单栏图标前后一致；支持浅色 / 深色外观与全应用 **80%–150%** 等比缩放；默认提供精简 14 项 macOS 原生 `NSMenu`（内置策略组测速、国旗节点与延迟徽章），也可在设置切换为磨砂控制中心。
- **系统代理与 TUN 双模免密接管**：首次开启 TUN 原地弹出 2 步安装引导完成一次系统级后台网络服务注册（root 二次强验签），此后系统代理与 TUN 均支持免密秒切且可并行开启；未安装服务时也可通过独立守护进程单独启用系统代理。
- **可验证应用更新与后台服务自同步**：内置 CryptoKit Ed25519 应用更新（核对完整文件树、固定叶证书指纹与 `CDHash`），下载校验就绪后由你自由决定重启时机；`0.13.0` 起后台网络服务支持协议代次协商与五重强验签防降级受控自更新，后续同证书版本升级可自动完成后台服务同步更新。
- **Wi-Fi 登录与断网自保护**：接管期间连续两次检测到需要网页登录或无法联网时自动暂停接管，按场景优先推荐「打开 Wi-Fi 登录页」或「重试恢复」（纯内网连企业 VPN 时不误断开）。详见[操作说明](docs/USAGE.md#wi-fi-需要登录或无法联网)。
- **防断网自愈与安全代理恢复**：退出应用（`⌘Q`）前排空释放代理与 TUN；后台服务重启或恢复失败时结合全部已启用网卡持久化配置与运行态配置（含 `__SCOPED__`）准确区分五种恢复结果，保留原端口保活监听防止断网，绝不覆盖第三方代理或 PAC 设置。
- **企业 VPN 协同与凭据原子保护**：原生支持 EasyConnect（无验证码、动态口令、短信验证码及冷却重发）与单对端 WireGuard（严格单对端与密钥语义校验）；已连 VPN 时支持热切 TUN 不掉线；凭据仅在当前认证成功后原子落盘，重新认证失败完整保留原有有效密码。
- **按需出口 IP 与防泄漏检测**：总览页内置零后台外联的「出口与防泄漏检测」卡片，按需一键实测当前选中节点的公网**出口 IP 与归属地**（支持一键隐藏掩码与复制）、**DNS 防泄漏**（TCP 53 / DoH 443 反射比对）、**IPv6 防漂移**及真实 **RFC 5389 STUN（WebRTC UDP）** 防护评估，直观定位系统代理与 TUN 接管的边界差异。
- **防泄漏与本机加密存储**：TUN 通过 Fake-IP 隔离公网 DNS，拒绝未实现的链式跳板节点防止静默降级暴露出口 IP，默认锁定代理 IPv4 出口防双栈漂移；配置、统计与记住的 VPN 凭据采用本机 `0600` 主密钥 + HKDF 派生密钥 AES-256-GCM 加密存储，支持 Argon2id 加密备份与一键回滚。

---

## 导航与快捷键

| 导航入口 | 说明 |
|---|---|
| **总览** | 四路网络协同卡片、出口 IP / DNS / IPv6 / WebRTC 按需防泄漏检测、快捷出口切换、实时速率曲线与订阅概览 |
| **代理与策略** | 节点网格/列表与策略组管理，顶栏一键直测（支持首跳握手与端到端 HTTP 204） |
| **企业 VPN** | EasyConnect / WireGuard 配置、隧道状态与公司网络范围协同 |
| **订阅** | 双列订阅卡片、一键互斥切换、拖放/HTTPS 预览与分级导入说明 |
| **分流规则** | 本机规则（含 `PROCESS-PATH` 精确路径匹配）、策略冲突预览与离线匹配测试 |
| **网络活动** | 实时连接（顶栏一键断开全部）、流量统计（含节点国旗）与脱敏日志诊断 |
| **设置** | 应用更新、证书信任、外观与缩放、菜单栏样式、后台服务、自动/自定义端口与加密备份 |

常用快捷键：`⌘1`–`⌘9` 切换页面 · `⇧⌘C` 复制终端代理命令 · `⌘+` / `⌘−` / `⌘0` 等比缩放 · `⌘F` 页内搜索 · `⌘,` 设置 · `⌘W` 隐入菜单栏 · `⌘Q` 退出并释放接管 · `⌃⌥⌘L` 全局呼出（可选）。

---

## 安装与升级

1. **安装**：打开 `Lanvia-0.13.0-arm64.dmg`，将 **Lanvia.app** 拖入「应用程序」（或 `~/Applications`）后启动，请勿直接从只读镜像运行。校验方式见[安装、升级与卸载](docs/INSTALL.md)。
2. **首次授权（仅需一次）**：
   - 在「设置 → 通用 → 应用签名证书」完成一次证书信任（仅限 `codeSign` 代码签名策略）。
   - 开启 TUN 时按原地引导弹窗完成一次后台网络服务安装，后续开关与同证书升级免重复授权。
3. **升级**：已安装 `0.12.1` 及以上版本可直接在应用内升级至 `0.13.0`；升至 `0.13.0` 后请按提示更新一次后台网络服务，此后未来同证书版本可自动同步更新。详见[应用更新与重启](docs/UPDATES.md)。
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
