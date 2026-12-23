# Lanvia（岚渡）验收记录

## 0.13.1 发布验收记录

2026-12-23 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书

- **定向缺陷修复与全量隔离副本反向验证**：针对 0.13.0 独立复审提出的 2 项 P1、4 项 P2 及更新测试有效性缺口完成逐项复现、最小修复与 10 项隔离副本反向验证（含令 `installNow()` 直接返回验证手动更新测试精准拦截）。
- **新增 gRPC 传输、网关隔离与 16 项最新前后端缺陷回归**：通过 `TestGRPC*`（含 `null` 标量与 443 默认端口 `:authority`）、`TestLeakCheck*`（含实际 `Router.Dial` 转发顺序对照、无响应禁标安全、独立 `ProxyGuard` 状态同步及 `ExchangeDNS`）、`TestSubscriptionRefreshBlocksTLSDowngrade`（真实自签 TLS 节点握手验证）、`TestGlobalModeReimportAfterDeletingLastFeed` 及 `gateway_test.go` 交接期序号对齐验证。
- **全套原生、构建与更新链验收**：通过 `make test`（含 `-race` 全部 8 个 Go 包、`proxy-test`、`guard.py`、`contract` 1632 用例、`physical-test`、`proxy-txn-test`、`upgrade-test`、`xpc-test`、`file-test`、`update-checks`）、`offline-routes-test`（含最小窗口 `912×614` 零溢出护栏、表单告警隔离、打码解耦、快捷键与菜单拉起主窗）、`offline-auth-test`（无验证码/动态口令/短信验证码/跨内核重启与临时换号）、`components-test`、`uninstall-test`、`update-test`（19 项正式手动交接与重查保包演练）、`make release-check`、固定证书签名 DMG、7 个公开 Release 附件及 Ed25519 本地与线上 `--online` 验签。

---

## 0.13.0 发布验收记录

2026-12-23 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书

- **升级机制与后台网络服务同步更新**：新增 `LV_PROTO_REV = 2` 协议代次协商、`launchd` + 二进制 SHA-256 摘要比对以及 `LV_UPGRADE` 五重强验签防降级自更新；通过 `tests/upgrade_check.c` 单元测试（覆盖路径穿越、符号链接拒绝、非有效签名、防降级拦截与原子替换）及 `internal/engine/upgrade_regression_test.go`（覆盖协议版本检测、旧服务不阻塞重启、退场流量刷新、Wi-Fi 并发探测与纯内网 VPN 保护）。同时加固特权安装流程消除用户态临时 plist 提权风险，并改为下载校验就绪后由用户可控重启更新。
- **全链路安全与可靠性回归**：通过 `tests/proxy_txn.c`（全启用服务持久化与运行态代理残留交叉核查）、`internal/catalog/security_regression_test.go`（拒绝未实现 `dialer-proxy` 与 `udp-over-tcp` 防止静默退化直连）、`internal/forward/direct_happy_test.go`（`NeedsIP` 命中 `DIRECT` 多 IP 回退）、`mac/Core.swift` fd 泄漏与 `Wire.receive` 解码容错及 `cleanupOrphanProcesses` 精确路径校验回归。
- **主界面出口 IP 与防泄漏检测验证**：新增 Go 全离线协议回环单测 `internal/engine/leakcheck_test.go`（启动本地 TLS Trace、TCP 53 / UDP 53 / DoH 443 DNS、RFC 5389 STUN UDP 与 SOCKS5 TCP+UDP 代理回环服务器，含 `-race` 竞态验证，覆盖仅系统代理 WebRTC 泄漏风险、TUN 全项无泄漏、TCP 53 屏蔽自动回退 DoH 443、DNS 泄漏检出、不支持 UDP 节点防回退、直连模式及并发防重入）以及 Swift 原生 `--offline-routes` 零外联默认态、IPv4/IPv6 隐私打码、国家旗帜本地化、派生过期态与安全复制验证。
- **全量原生界面、菜单栏与交互验证**：通过 `native-test`、`measure-test`、`offline-routes-test`、`offline-auth-test`、`components-test`、`uninstall-test`、`update-checks`、`update-test`（11 项自动更新与回滚演练）及 88 张全新原生截图与 38 组浅/深色同尺寸零跳动核查（96 组前景背景最低对比度 `4.67∶1`），后台待命核心 CPU `0.0001%`、物理内存 `9.72 MiB`，回环隧道双向各 20 MiB 传输通过。
- **打包与校验**：`./toolchains/verify test`、`make release-check`、固定证书签名 DMG、7 个公开 Release 附件及 Ed25519 本地与线上 `--online` 验签全部通过。

---

## 0.12.1 发布验收记录

2026-12-23 · 构建 24 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书

- Wi-Fi 与代理恢复通过原生离线回归。覆盖同一 Wi-Fi 上重定向与超时交替、短暂切网、未确认代理解除时保留原监听、网络内核退出与快速重启、用户选择保持断开。恢复前验证了旧进程和端口已释放。
- 本机模拟网关通过免验证码、动态口令和短信验证码测试。暂停时已登录的 VPN 注销，恢复时不自动重放认证。
- 全量 `make test`、卸载保护、组件替换保护、只读镜像验签和内容核对通过。正式更新包通过 0.12.0（构建 23）至 0.12.1（构建 24）的离线验签和文件树比对。临时应用副本通过 11 项更新演练，含延后、取消、损坏包拒绝、启动失败和回退。
- 原生界面通过 9 个页面 × 2 档尺寸 × 2 种外观、13 个弹窗的浅深色检查及前台焦点检查。回环网关完成双向各 20 MiB 的传输。离线图库的验证码截图按当前原生尺寸核对，100%、90%、80% 三档分别替换为错误尺寸时均触发断言。
- 依赖分别通过离线模块包与全新公开模块缓存验证。测试未改动真实网络接管设置。公司或酒店的认证弹窗、实际网卡切换和特权服务接管仍需按[现场验收步骤](DEVELOPMENT.md#wi-fi-登录与断网)核实。

---

## 0.12.0 发布验收记录

2026-12-22 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书签名版

在 0.10.9 基础上，完成系统代理事务化恢复与防断网闭环、企业 VPN 认证与凭据保护加固、WireGuard 导入严格校验及跨语言回归验证：

- **系统代理与防断网自愈验证**：C 层 `proxy_txn.c` 全分支故障注入（含持久化与运行态 `__SCOPED__` 一致性核查）、真实匿名 XPC 跨语言测试 `TestSysProxy*`（20 轮 `-race` 零竞态）、Swift 原生 `--offline-routes` 手动清理 A–H 场景与设置页入口/重复帧/重新激活回归全部通过，并完成全套隔离错误注入反向验证。
- **企业 VPN 认证与凭据存储验证**：连续多轮 `--offline-auth`（60ms / 0ms 无验证码、动态口令、短信验证码、重新认证回执到状态帧确定性窗口非短路双验证、原子凭据替换与旧钥匙串清理分离）全部通过。
- **全量构建、签名与更新链验收**：`./toolchains/verify test`、`./toolchains/verify build`、`components-test`、`uninstall-test`、`update-test`、`deliver.py`、`package_update.py`、`release_files.py`（严格 7 个公开附件）与 `verify-update` 校验全部通过。

---

## 0.10.9 发布验收记录

2026-12-21 · 构建 22 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书签名版

在 0.10.7 基础上，完成全应用 1:1 像素级视觉重构、旗舰级原生 `NSMenu` 默认菜单栏、双列 Bento 多订阅一键切换页、392pt 6 格 OTP 企业 VPN 认证浮窗与全套配置弹窗渐进式折叠：

- **视觉规范与原生实机渲染验证**：96 组浅/深色前景背景组合 WCAG 对比度实测最低 `4.67∶1`（≥ `4.5∶1`），38 组全应用浅/深色同尺寸真机截图对照零跳动通过，原生 QA 全流程（含 80%–150% 缩放、6 格 OTP 焦点/重试、多订阅互斥切换及 macOS 27 原生菜单 SF Symbols 图标）全绿通过。
- **全量回归与线上验签**：全量 Go 竞态与单元测试（含 `TestPopoverPreferenceAndExclusiveFeeds`）、11 项 `update-test`、`components-test`、`uninstall-test`、`release-check`、本机 `0.10.7 → 0.10.9` 自动升级验签及线上 `--online` 验签全部通过。

---

## 0.10.7 发布验收记录

2026-12-21 · 构建 20 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书签名版

在 0.10.6 基础上，完成非公证升级钥匙串零弹窗改造与系统设置后台图标修复：

- **本机 `0600` 加密存储与平滑迁移验证**：独立实测 `Vault` 私有目录 `0700`、密钥文件 `vault.key` `0600`、HKDF-SHA256 独立派生密钥 + AES-256-GCM 加密 `credentials.lv` `0600`、密文防明文泄露、宽权限/篡改拒绝、跨不同二进制 `CDHash` 零弹窗读写及移除清理全部通过。
- **后台服务图标元数据补齐**：`SystemDaemon.plistData` 写入 `AssociatedBundleIdentifiers: ["local.lanvia.development"]`，新增只读 `needsMetadataRefresh` 检查与设置页「更新服务信息…」一键刷新引导。
- **全量回归与线上验签**：双模式 `swiftc -typecheck`、`./toolchains/verify test`、11 项 `update-test`、`components-test`、`uninstall-test`、`release-check`、本机 `0.10.6 → 0.10.7` 自动升级验签及线上 `--online` 验签全部通过。

---

## 0.10.6 发布验收记录

2026-12-21 · 构建 19 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书签名版

在 0.10.5 系统级 LaunchDaemon 实机验证通过基础上，彻底清除包内与代码中残留的旧版 `SMAppService` 后台服务痕迹：

- **零 BTM 扫描建档**：`tools/build.py` 移除 `Contents/Library/LaunchDaemons/*.plist`，`tests/bundle.py` 锁定断言该目录不存在，`Tunnel.swift` 移除全部 `SMAppService.daemon` 调用，后台服务完全走标准 `/Library/PrivilegedHelperTools` + `/Library/LaunchDaemons`。
- **全量回归与线上验签**：双模式 `swiftc -typecheck`、`./toolchains/verify test`、11 项 `update-test`、`components-test`、`uninstall-test`、`release-check`、本机 `0.10.5 → 0.10.6` 自动升级验签及线上 `--online` 验签全部通过。

---

## 0.10.5 发布验收记录

2026-12-21 · 构建 18 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书签名版

在 0.10.4 基础上，彻底根治由 macOS `SMAppService` BTM 历史 ad hoc `cdhash` 缓存导致的「错误 1 / `-67050`」问题：

- **标准系统级 LaunchDaemon 托管**：新增 `SystemDaemon` 管理 `/Library/PrivilegedHelperTools/local.lanvia.development.network`（`root:wheel 0755`）与 `/Library/LaunchDaemons/local.lanvia.development.network.plist`（`root:wheel 0644`），安装与卸载均先优雅清理旧版 `SMAppService` 后台进程且绝不触碰任何用户数据或钥匙串凭据；配合固定 `certificate leaf` XPC 双向强校验，彻底摆脱 BTM 缓存死锁，实现一次安装、后续升级永久免修免密。
- **全量回归与线上验签**：双模式 `swiftc -typecheck`、`./toolchains/verify test`、11 项 `update-test`、`components-test`、`uninstall-test`、`release-check`、本机 `0.10.4 → 0.10.5` 自动升级验签及线上 `--online` 验签全部通过。

---

## 0.10.4 发布验收记录

2026-12-21 · 构建 17 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书签名版

在 0.10.3 固定证书签名版基础上，针对实机反馈完成两项关键修复并全量回归：

- **证书信任原生安装修复**：`CertificateTrust.install()` 切换为 `SecItemAdd` + `SecTrustSettingsSetTrustSettings(.admin)`（限定 `kSecPolicyAppleCodeSigning`），彻底消除 macOS 15+ 经 `NSAppleScript` 调 `security` 子进程缺少 GUI 授权会话返回错误 1 的问题。
- **后台网络服务 EPERM 识别与非破坏性探测**：`onApplicationUpdated()` 改为只读探测不擅自卸载；`manageNetworkService()` 识别 `NSPOSIXErrorDomain` `EPERM (1)` 自动引导至「登录项与扩展」，注销后等待 350ms 缓冲再登记。
- **全量回归与线上验签**：双模式 `swiftc -typecheck`、`./toolchains/verify test`、11 项 `update-test`、`components-test`、`release-check`、本机 `0.10.2 → 0.10.4` 实机升级验签及线上 `--online` 验签全部通过。

---

## 0.10.3 发布验收记录

2026-12-21 · 构建 16 · Apple Silicon / macOS / arm64 · `Lanvia Code Signing` 固定证书签名版

在 0.10.2 桥接版实机验证通过后，正式启用 10 年期专属固定代码签名证书（SHA-1：`c87ab4f9bd32cae6427b4d7a11c3afa9ef119842`）签发主程序与全部 5 个内嵌组件：

- **证书签名与 XPC 互认校验**：`tools/build.py` 注入 `build.CertLeaf` 并将 `lanvia-network` 的 `LV_CLIENT_REQ` 切换为固定叶证书指纹匹配；`tests/bundle.py`、`tests/components.py`、`tests/independence.py` 与 `tools/verify_image.py` 全项验证 6 个 arm64 证书签名可执行文件及镜像完整性。
- **升级链路与全量回归**：验证由本机 `0.10.2`（构建 15）向 `0.10.3`（构建 16，证书签名版）自动升级端到端验签通过，同时 `./toolchains/verify test`、11 项 `update-test`、`deliver.py`、`release_files.py`（严格 7 个公开附件）与线上 `--online` 更新链验签全部通过。

---

## 0.10.2 发布验收记录

2026-12-21 · 构建 15 · Apple Silicon / macOS / arm64

在 0.10.1 全量实机验收基础上，完成全生命周期防断网加固、应用签名证书平滑迁移基础设施与出口 DNS 并发竞速改造：

- **全生命周期与代理加固**：验证退出前排空等待后台服务归还代理与 TUN、`ProxyLease` 缺省本地绕过列表（`127.0.0.1` / `localhost` / `*.local` / `169.254/16`）自动补齐与可逆还原、`ProxyGuard` 同进程授权兜底、失败即时清日志及 `clean` 死代理清理，以及启动孤儿清理与死代理只读检测。
- **签名证书基础设施与 UpdateKit 双模式校验**：实测 `SecStaticCodeCheckValidity` 与 `codesign --verify -R='identifier "..." and certificate leaf = H"..."'` 双重锚定固定叶证书指纹 + 精确 `CDHash`，保持 ad hoc 11 项自动更新演练（`update-test`）全通且兼容后续固定证书签名版本无缝自动升级。
- **出口 DNS 并发竞速与全量回归**：新增 `TestRaceV4LookupsFastArmWinsAndCancelsSlowArm` 与 `TestRaceV4LookupsDefinitiveEmptyWinsOverBlackhole` 竞速单测（含 `-race`），确认 TCP 53 黑洞时 DoH 毫秒级胜出并立刻取消慢路径；`./toolchains/verify test`、`offline-routes-test`、`offline-auth-test`、`update-test`、`verify-update` 与 7 个公开 Release 附件完整性检查全部通过。

---

## 0.10.1 发布验收记录

2026-12-20 · 构建 14 · Apple Silicon / macOS / arm64

在 0.10.0 全量实机验收基础上，新增只读 XPC 后台网络服务探测与全局一键修复引导：

- **后台服务探测与一键修复**：新增 `lv_identify` / `IdentifyService` 与引擎只读命令 `serviceCheck`，并在 `TestServiceCheckIdentifiesStaleAndHealthyService` 验证签名失配（`tun_identity`）、无响应（`tun_service_down`）与健康态，确认只读探测不改变任何网络/代理配置；验证系统代理在服务失配回退 `ProxyGuard` 时保留可修复状态并由全局横幅、设置页与菜单栏控制中心共同提供一键修复入口。
- **全量回归与制品校验**：`./toolchains/verify test`（含 `peer_darwin.c` `-Werror`、XPC、Contract、ProxyGuard、UpdateChecks、96 组对比度及全部 8 个 Go 包 `-race` 测试）、`offline-routes-test`、`offline-auth-test`、11 项自动更新演练（`update-test`）、`verify-update` 离线与线上验签及 7 个公开 Release 附件完整性检查全部通过。

---

## 0.10.0 发布验收记录

2026-12-20 · 构建 13 · Apple Silicon / macOS / arm64

本版本已合并 0.9.3 之后的所有未发布修复与界面重构，并完成离线隔离回归测试及本机实机联调：

- **原生界面重构与全表面缩放**：完成总览四路网络协同、毛玻璃菜单栏控制中心、Clash 风格节点卡片、网络活动三合一视图、全应用 80%–150% 六档等比缩放与悬停/按钮层级打磨；`tools/brand.py` 与 `tests/typography.py`（96 组浅/深色组合，最低对比度 4.54∶1）全部通过。
- **系统代理、TUN 与企业 VPN 联调**：实机验证系统代理独立直开、TUN 后台网络服务免密接管、企业 VPN（含旧版网关数据隧道 TLS 1.1 兼容、手动重发验证码与网关下发公司网络范围授权）以及已连 VPN 状态热切 TUN。
- **WebRTC / DNS 防泄漏与代理固定 IPv4 出口**：`TestWebRTCSTUNAndNonAddressDNSNeverLeakToPhysical`、`TestUDPWithTCPOnlyNodeNeverLeaksPublicSTUNToPhysicalDNS`、`TestBlockProxyIPv6LocksExitToIPv4AndBlocksV6Only`、`TestTUNBlocksProxyAAAAWhenIPv6Disabled` 回归全通，确认 STUN、非 A/AAAA 查询零泄漏且默认关闭代理 IPv6 时锁定节点固定 IPv4 出口。
- **自动化回归与制品校验**：`./toolchains/verify test`（含 `go mod verify`、`go vet`、`proxy-test`、`guard.py`、`contract`、`physical-test`、`xpc-test`、`file-test`、`update-checks` 及全部 8 个 Go 包 `-race` 测试）、`offline-routes-test`、`offline-auth-test`、更新包 Ed25519 验签（`.build/verify-update`）及 7 个公开 Release 附件完整性检查全部通过。

---

## 0.9.3 发布时的验收记录

2026-12-18 · 构建 12 · Apple M5 Pro / macOS 27.3 / arm64

**结论**　试用版已通过本机和隔离环境验收。应用、内核、独立构建和模拟网络有实测证据。公司 EasyConnect 网关、实际系统代理与特权 TUN 尚未验收。未改动本机代理、路由、DNS、TUN、登录项、原有客户端或其配置，未安装服务，未向企业网关发起连接。

## 本次修复验证

- 在模拟 DNS 中重现了虚拟地址被当成失效映射拦截的问题。回环 CONNECT 代理只收到目标域名和端口。测试源站经 TLS 收到预期路径。单独验证了 DNS 只解析一次、公网 IP 固定、受保护和混合结果拒绝、阻止回环、拒绝跳转、备份清除本机代理授权。远程节点的地址检查保持独立。
- 含 18 个要求跳过证书校验的合成 Trojan 节点仍可解析，预览给出汇总警告，重新读取净化配置后不含跳过选项。使用本机 TLS 服务检查证书不可信时拒绝连接。另用成品内核预览并应用含 18 个节点、3 个策略组、11,001 条规则的合成文件，核对警告和仅内存保存。
- 使用专属临时粘贴板在两种外观的导入页验证键入、粘贴、更换、失焦、禁用、清空和辅助功能值。真实订阅地址和节点数据不进入发布材料。第三方是否返回可用内容取决于服务商，遇到跳转时不继续请求。
- 在临时应用中点红色关闭按钮，检查程序坞显示策略、菜单栏入口、内核进程和回环监听。通过菜单重开，检查前台窗口与原有图标偏好，再测迅速重开和自定义链接。已连接的模拟 VPN 在关窗后保持同一会话。用菜单栏和应用菜单分别触发正常退出并检查内核进程结束。未使用真实程序坞右键菜单或实际系统网络接管。

## 如何读这些结果

- **本机** 指本机可重复运行的程序、签名、进程计数器、原生控件或浏览器检查。
- **隔离网络** 使用回环 HTTPS 服务、测试 CA、随机临时密钥、合成的企业地址、进程内 IP 栈与独立节点。测试隧道中确实传输字节。真实企业认证、机房资源和外网出口 IP 未核对。
- **模拟系统** 使用注入的网卡、路由、代理、钥匙串、权限结果或通知事件。此类结果不证明 macOS 会授予权限。
- **待验证** 包括未获授权、缺少现场条件或无法由上述测试推导的行为。操作条件见[后续实机清单](RELEASE-CHECKLIST.md)。

[开发与复测命令](DEVELOPMENT.md)列出工具链、离线构建、浏览器和原生测试入口。原生验收目标以优化模式编译同一套 Swift 界面代码，临时标识与专用测试入口启用隔离环境，调用交付版内核。产品不包含此入口或测试网关。

## 连接与分流

`go vet` 与 `go mod verify` 通过。Go 竞态检测连续跑两轮，每轮 103 个顶层测试，连同子测试每轮记录 156 个通过事件，合计 312 个。8 个有测试的包全部通过，没有失败或跳过的用例。另 5 个命令或测试支持包没有独立的 Go 测试文件。包含独立 PostgreSQL 验收。以下为主要判据。

|场景|实际检查和结果|验证环境|
|---|---|---|
|公司局域网|同一份规则把指定 Git 主机交给本地解析，数据库 IP 直连。另一个公司域名按 MATCH 走代理。对个人不使用的主机配置明确 REJECT 后，既没有解析也没有拨号|模拟本地解析和物理出口，回环实际收发|
|登录中|保留原有规则。等待手动口令时普通连接仍可传输。取消或登录失败不启用任何公司范围覆盖|回环网关与独立节点|
|在外、连接成功|公司域名由隧道 DNS 解析，公司 IP 直接进入隧道。独立节点没有收到对应请求，已有不再符合策略的连接关闭。授权协议、端口和解析出的 IP 都须通过检查|回环 TLS 通道、DNS 与虚拟 IP 栈|
|个人使用及断开|手动断开和强制掉线分别测试。企业连接终止，新请求恢复原规则，直连、节点和显式阻断分别生效。公司域名可能再次到普通 DNS 或节点|回环节点请求计数、连接 EOF 及新流响应|
|不随 VPN 改动的流量|同一个规则表在办公室、等待、已连接、断开后均能完成国内示例站直连、外部示例站经策略组、打印机 IP 直连。核对每一轮本地和上游的解析、连接次数及收发内容|隔离网络，没有调用真实打印机或外部站点|

当前默认行为由 `TestOneRuleSetAcrossVPNConnection` 和 `TestConnectionPolicyOnWire` 验证。前者的七个目标在断开时分别产生 2 次本地解析、4 次本地连接、2 次节点解析、2 次节点连接、0 次企业解析。接通后对应次数为 1、2、1、1、3，另一个公司目标为数字 IP。后者从真实内核请求入口核对进入和离开隧道的连接与诊断。`TestThreeScenesOverMixedProxy` 仅保留历史策略回归。界面不设置地点场景。

- **真实应用协议、模拟内网**　SSH 客户端通过本地 SOCKS5 和隧道核对临时主机公钥，完成公钥认证，读取固定测试命令的返回值。服务端不执行任意命令。另从 PostgreSQL 18.7 源码构建独立实例，数据库端禁用 TCP 监听，通过回环前端和模拟隧道转接两个私有 Unix 套接字。`psql` 经 SCRAM 完成认证，得到指定测试用户、乘法结果 42、服务端 IP 为空且监听地址为空。两项都核对企业 DNS、包收发与 VPN 字节归属，在当前和历史策略下分别通过。
- **门户与认证**　覆盖私有 CA、错误主机名、不受信任证书、低于 TLS 1.2 的通道、错误密码、无需口令、手动口令、错误重试、过期、取消、并发、重登、测试登录后重复口令、复制配置及端口格式。覆盖错误成功信息、HTTP 200 内的失效状态、隧道拒绝、分段控制数据、缺失企业 DNS、畸形包和网络中断。两端 WireGuard 测试包含握手、错误对端和双栈收发。
- **TUN 与代理**　包栈测试覆盖 TCP、UDP、IPv6、Fake-IP 与断开后的旧映射。显式直连的目标使用本地解析，明确阻断的目标没有新查询，IPv4 与 IPv6 合成地址分别验证。回环入口检查请求头隔离、自身回环、节点指回监听地址及停用单入口。固定路由模拟验证未连接时保留局域网，本次新旧授权重叠均要复查。只有明确依赖 VPN 的 IP 规则在离线也要求保护。
- **订阅与数据**　检查组选择、导入预览、更新失败保留、导入不改本地隐私选项、覆盖提示、远程地址边界、启用开关、并发上限、加密备份、迁移和异常恢复。覆盖单条连接关闭、分组、周期、跨日、流量配额、停用记录、日志轮转及清理。
- **分流预览**　`TestPreviewUsesRealRulesAndSelectedNode` 用虚构节点覆盖国外站点走订阅、切换节点和组内直连。特定国内域名可阻断、局域网可走指定节点。手动公司范围在未登录时也走普通策略。原生测试逐项检查未导入订阅、等待解析、域名直连、组内选择和菜单切换后的显示。

## 启动自动更新

- `make update-checks` 核对三段版本数值比较、同版本跳过、签名和文件树。55 个无效输入被拒绝，覆盖错误签名、公钥、平台、应用标识、版本倒退、重定向、文件大小、权限、软硬链接及摘要。增加了嵌套路径、空格、中文文件名及根目录别名回归。
- `tests/update.py` 创建一次性密钥、独立身份和临时 Applications 目录，把清单和 ZIP 通过本地夹具交给正式验证代码。旧进程实际退出，助手使用同一文件系统原子交换，新进程通过 NSWorkspace 启动。核对进程 ID、签名、启动回执、跳过重复请求及目录清理。11 项场景包括正常更新、编辑中等待、关闭更新、同版本、交接前取消、签名无效、包被改动、文件树或 CDHash 不符、启动中退出和内核不匹配。后两项均恢复并打开旧版。
- 复现并修正异步主队列中退出时的嵌套事件循环阻塞，以及短命进程在启动服务中残留导致恢复等待。改由主运行循环发起退出，并在本进程启动的目标失效时复核进程是否还存在。文件校验曾因临时目录的 `/var` 与 `/private/var` 前缀不同而误拒绝，现按实际枚举层级计算相对路径。
- `.build/verify-update` 用随版公钥验签正式清单与安装 ZIP，核对同版跳过、旧版可升级。还使用 v0.9.2 标签的下载与验证代码及构建 11 的应用身份、公钥，检查构建 12 的签名、解压、文件树、权限及原构建。该命令只做验证，不替换正在使用的应用。在另一台 Mac 的真实安装位置跨两个公开版本升级仍待验证。

## 原生界面和系统集成

[浏览 88 张本机截图](gallery/index.html#otp-input)。图中的账号、网关、节点、连接和流量均来自测试环境。截图仅含窗口内容区，排除了 macOS 标题栏、背景与阴影。

|检查|结果与证据|
|---|---|
|口令输入框|在 100% 下，普通登录和口令窗均为 512 × 306 pt，内容区 512 × 274 pt。安全输入框 380 × 27 pt。读取实际 `NSSecureTextField` 的字体和占位属性，核对 12 pt、常规 400、左对齐。聚焦后向 `NSTextView` 编辑器插入演示字符，核对字号、对齐和掩码。错误后原窗清空，不改变位置或尺寸|
|认证交互|关闭主窗口后自动聚焦。验证 Esc 取消、回车提交、错误后挑战轮换、正确口令、重复状态通知、变更网关拒绝旧登录框、模拟睡眠与唤醒。一次完整原生运行核对 2 次登录、2 次注销、3 条隧道通道和 1 次续期。使用原生输入控件，未读取系统剪贴板|
|缩放|验证「窗口」菜单、⌘−、⌘=、⌘+、⌘0、80% 至 150% 六档、主窗口边界、90% 编辑表单和 125% 认证窗。输入三位模拟值后切换 90%、80%、110%、125%、150%、100%，各档检查编辑器、选区、内容、挑战标识、实际尺寸与主窗隐藏状态。前台整轮均保持口令窗为键盘焦点。[90%](gallery/index.html#zoom90-otp) · [80%](gallery/index.html#zoom80-otp)|
|字体和尺寸|Google Sans、中文苹方回退、14 种文字用途和等宽数字通过。9 页 × 两种尺寸、13 个实际表单、原生菜单和认证各状态共 38 组同尺寸浅深色对照。全尺寸 1152 × 754，紧凑 912 × 614。96 组自定义文本与背景配色最低 4.54∶1，未把系统控件、占位符或装饰线计入|
|图标|核对定稿资源与 B 原版安装卷。AppKit 与工作区图标解析器返回的蓝青轮廓分别与原始导出图重合约 99.5% 和 98.8%，受系统遮罩影响。真实 `NSStatusBarButton` 绘制 20 种状态 × 浅深色 × 1×/2× 位图，共 80 项。检查名称、模板、像素和实际切换。物理屏幕、Dock 及访达肉眼核对待做|
|菜单交互|在真实 `NSStatusItem` 上触发原生菜单，读取按钮与菜单窗口的屏幕坐标，检查菜单上沿未覆盖按钮。测试中观察到的菜单尺寸为 272 × 390 pt。测试副本对原生视图附加浅深外观，没有改系统主题。勾选、策略组切换、主窗口关闭时从菜单发起登录、口令入口与重新认证均读取同一内核状态|
|快捷键与通知|临时注册 F19，分派自身及无关事件并解除注册。核对配额提醒阈值、敏感信息排除和本地通知内容。仅查询系统授权状态，未申请登录项或通知，未实际投递|
|辅助组件|代理归属和恢复模拟覆盖 EOF、信号、强制停止、其他应用后来修改、拒绝恢复、密钥及版本不符。432 项网络服务状态及授权组合通过。普通用户匿名 XPC 验证正确两端、拒绝错误客户端、拒绝错误服务端。没有注册服务或打开真实虚拟接口|
|导入、卸载与共存|临时文件验证容量限制、权限、符号链接和替换。模拟卸载覆盖预演、运行中拒绝、待恢复保护与异常签名。组件替换和签名标识不符均拒绝。只核对隔离性和冲突处理，未实际替换、卸载已安装软件|
|浏览器|Chrome 独立临时资料目录，9 页 × 3 个宽度，检查浅深色、菜单、20 种状态、搜索、选择、失败回退、口令重试、首页和比例。额外逐张解码 88 张原生对照图并检查尺寸。页面未发出外部请求|

### 测试期间发现的问题

- 0.9.3 复现了程序坞状态切换后窗口已显示却未获得焦点的问题。补上用户主动打开窗口时的激活处理，复测菜单重开、快捷键和后台口令输入。原生回归还复现了表单收起后仍持有输入的情况。现在关闭导入页时主动清除地址，并在视图销毁时再次检查。
- 使用已有 Go 缓存构建时发现部分 cgo 对象以当前机器为最低系统版本。将最低系统版本显式传给 C 编译器和链接器，重新构建后相应警告消失。检查内核装载命令为 macOS 15.0。未在每一代 macOS 上运行。
- 以下历史问题保留自早期试用版。

- 断开 VPN 后，手动范围和历史授权一度会阻止公司局域网开启普通 TUN。复现后改为只核对当前需要保护的地址范围。新增 `TestDormantAndActiveRoutesOnOfficeLAN`。重叠的当前授权仍被拒绝。修复始于 0.9.1，详见[变更记录](../CHANGELOG.md)。
- 撤销与重新保存缩放偏好曾影响网络配置，写入被拒时下一档不正确。增加预览、回滚和权限拒绝回归。检查焦点时两次前台断言未满足，一次在缩放后，一次在操作前已记录应用未激活。未能确定两次均由相同原因触发。增加仅本应用的激活记录后完整前台复测通过。应用在后台时不能保证系统分配键盘焦点。
- 原生回归曾在应用失去前台后中断菜单跟踪，也出现过口令窗已显示但没有键盘焦点的情况。保留原位置、菜单和焦点断言，单独重跑通过。菜单样本采用成功完成全部流程的轮次。
- 浏览器退出后曾有临时资料写入导致清理报错。测试工具等待子进程管道关闭并有限次重试，仅清理本次临时目录。连续三轮通过，增加小尺寸口令对照后再次通过。
- 首次预备离线构建在 CLI 版本检查处失败，同一树重建通过，未确定第一次失败原因。保留原超时限制，增加明确的失败诊断，检查全部版本及 API 字符串。最终交付的复核方式见[独立构建流程](DEVELOPMENT.md)及下方打包记录。

## 启动、菜单及资源

两份临时应用都从新进程启动。用进程启动时间到首份内核状态衡量启动，未清空系统和文件缓存或重启设备。时间包含测试入口。菜单耗时从触发状态按钮到观察到实际菜单窗口可见，观察计时器的间隔为 10 ms。每轮连续打开 11 次，测量值包含测试调度时间。

|原生测试|进程启动至首份状态|窗口初始化后至内核就绪|首次打开菜单|菜单中位数|
|---|---:|---:|---:|---:|
|界面验收|699.3 ms|70 ms|39.74 ms|25.92 ms|
|资源采样|783.7 ms|74 ms|63.91 ms|27.99 ms|

下表每列中斜杠前为界面进程，后为内核。CPU 为一个逻辑核的百分比。使用 `proc_pid_rusage` 进程计数差量，CPU 时间单位与 `getrusage` 对照。物理占用取区间末值，两个进程均不含独立的流量发生器和模拟服务。

|状态与时长|CPU（%）|物理占用（MiB）|能量计数（mJ）|写入（B）|
|---|---:|---:|---:|---:|
|隐藏、空闲 62.60 秒|0.0127 / 0.0002|130.33 / 9.31|1.7920 / 0.0099|0 / 0|
|显示、空闲 15.21 秒|0.0317 / 0.0000|59.47 / 9.31|0.6155 / 0.0000|0 / 0|
|持续传输，截图前 10.02 秒|1.0835 / 5.6209|243.31 / 12.83|33.9549 / 147.8761|4096 / 0|
|传输全段，含切页和截图 21.71 秒|3.1389 / 5.3866|382.70 / 13.49|1844.1561 / 357.7901|446464 / 0|

- 持续传输完整校验了 320 个 64 KiB 数据块，约每秒 16 块，应用显示上、下行各 20 MiB，测试网关记录 1 次 DNS、23,701 个包。全段包含截图前的传输采样，不能相加。
- 隐藏期间界面和内核分别记录 38、4 次中断唤醒，处理器空闲唤醒分别为 0、0。隐藏和静止的可见窗口均核对了流量时间戳没有无效推进。开始传输时连接及统计恢复更新。
- 截至传输结束的最大物理占用分别为 504.20 和 13.49 MiB。界面进程还负责位图和截图编码，包含这些缓存。能量值仅供同环境对照，无法推算整机续航或实际企业网关长时间运行开销。

单核基准每项运行三次，取中位数。5 万条后缀规则命中末项约 334.2 ns，3 万个公司资源中查询未命中的普通目标约 350.3 ns。一万条连接的摘要约 54.6 µs，完整快照约 5.00 ms，流量排序取 100 条约 6.24 ms，搜索并按应用聚合约 1.12 ms。基准只覆盖内核内存操作，不包含 IPC、网络延迟或原生列表绘制。排序和聚合仍有约 2 MiB 级的临时分配。

## 打包和独立性

- 使用 Go 1.27.5 和官方漏洞库的本地快照（更新时间 2026-12-16 21:59:06 UTC）。`govulncheck` 未报告已知可达漏洞。公开数据库存在时差，也不覆盖所有 Swift、C、系统和逻辑问题。详见[安全与通信](SECURITY.md)。
- 独立目录仅解开源码和模块压缩包，初始模块及构建缓存为空。用本地文件代理装入锁定依赖，关闭联网代理与 VCS 获取，重建 App。相同工具链下 80 个文件逐字节一致。16 个实际链接的 Go 模块及版本与随包 [SBOM](SBOM.cdx.json) 一致。项目不依赖参考目录或 Git。保留的协议、许可、地域数据和来源名称见[来源与复用](../THIRD_PARTY.md)。
- `Lanvia.app` 的主程序、CLI、内核、代理、网络及更新辅助程序只含 arm64。Bundle ID 为 `local.lanvia.development`，签名为 ad hoc，无 Team ID，无 Developer ID 及公证。主包 CDHash 为 `6cc1f9b7bf641cad8a7976b9da291312ddc7d35e`。深层严格验签通过，不能凭此证明发行身份或保证 macOS 同意特权注册。
- `Lanvia-0.9.3-arm64.dmg` 的 SHA-256 为 `e75b9dd73ab6661b1032178686ddb266d7074513c8cc679535bcae783299f688`。只读挂载并核对卷图标、Applications 链接、应用树、签名及逐文件散列。镜像未做独立开发者签名。源码和模块包摘要见交付目录的 `SHA256SUMS`。

## 仍须现场验证

真实 EasyConnect 登录、网关 TLS 及挑战兼容、企业 DNS 和实际授权、真实订阅节点出口、系统代理及其崩溃恢复、TUN 服务安装和路由、登录项、钥匙串交互、原生通知送达、实际睡眠换网、开机、多个显示器和第三方客户端接管共存均未完成现场验收。未在日常使用的应用目录安装、替换或卸载。实机测试应使用获得授权的账号和环境，遇不兼容或不可信证书时停止。当前包适合本机受控验证，尚不能以此判断能否替代现用网络客户端。
