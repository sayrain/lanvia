# Lanvia（岚渡） · 参考源码只读审查

审查时间 2026-12-18。目标是识别能进入独立 Apple Silicon 客户端的能力和边界。结论是**不运行、不整体集成参考程序及其内核**。复用协议字段和经过单独评估的库。以下结论仅限列明的快照、静态路径和公开公告，不保证没有后门。没有执行参考代码、安装脚本或二进制，也没有向公司或订阅服务发送请求。

> 本文保留第一阶段的取舍记录。后续版本调整了分流和备份，并加入[独立更新验证](UPDATES.md)。VPN 已连接时公司范围优先，断开后回到普通规则，选中的订阅节点可能接收公司域名。备份默认去凭据，另有用户主动选择的加密导出。现状见[分流说明](USAGE.md)和[安全与隐私](SECURITY.md)。

## 版本和方法

根据[源码归档说明](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)按提交下载 tar.gz，不含 Git 历史。核对 [v2.5.10](https://github.com/ryanzhangtianran/Connaio/releases/tag/v2.5.10) 和 [v2.5.11](https://github.com/ryanzhangtianran/Connaio/releases/tag/v2.5.11)。检查时后者仅有 Linux 和 Windows 安装附件，前者有 macos-arm64.dmg，故选 **v2.5.10**。两者仅 CHANGELOG.md、frontend/src/RuleDialog.tsx、internal/app/settingsservice.go 不同。两份 .gitmodules 均声明路径 connaio-core，分支 main 仅为提示。递归 Git 树的 160000 gitlink 指向同一 9b605905f31ffc14580cb6938ef24c8606b8ac2d。核对两份主程序各 226 和内核 1,110 个 blob 的 Git 对象散列，无缺失，内核无下一层子模块。归档本地 SHA-256 见来源表。此检查无法独立证明发布者身份，GitHub 重新压缩可能改变归档哈希。

盘点目录、依赖锁、二进制魔数、URL、进程启动、环境变量、文件与 UI 桥接。人工跟读敏感路径。主程序中的十个二进制资源为图片、图标及两份字体，内核两张 PNG，另含 CA 集与测试 PEM。没有在这两份快照里发现随附的 Mach-O 内核。未下载上游安装包，不能由源码反推上游发布物或 CI 密钥安全。其余五份仅用于协议、许可和交互对照，不按可运行组件信任。详细清单位于同级独立参考目录 metadata，含 *-tree.json、*-urls.txt、*-binary.json、*-security.json 和 *-osv.json。

## 上游模块和数据流

```text
React 窗口、托盘、CLI
  ├─ Wails 绑定 → internal/app（VPN 草稿、设置、测速、更新）
  │                ├─ internal/profile（订阅、override、本机规则）→ 磁盘和 ZIP
  │                ├─ internal/sysproxy → networksetup
  │                └─ internal/daemon → SMAppService → root 内核
  └─ internal/core → Unix 控制接口 → hub/route → 配置合并和出站
       ├─ 普通代理、规则、DNS、TUN、订阅 provider、IP 数据库
       └─ adapter/outbound/easyconnect → transport/easyconnect
          ├─ 账号、RSA 密文、可选动态码 → 门户 → 会话 cookie
          ├─ TLS 会话、资源列表 → 令牌 → 控制连接 → 隧道地址
          └─ 用户态 IP 栈 ↔ 收、发两个 TLS 流 ↔ VPN 网关
                    ↘ 资源、DNS、错误、连接及流量 → UI、日志、历史
```

## 风险和处置决策

路径未注明时相对于主程序，核表示配对内核。严重性按对本产品的影响评估，未把可配置行为或代码危险点当作已利用的攻击。

|等级|证据和影响|处置及待核实项|
|---|---|---|
|严重|核 transport/easyconnect/tls.go 34–42、100–105、161–193、401–425 仅提取首张证书公钥，无证书链、有效期、主机名验证。隧道只报 TLS 1.1 与 RC4。门户和隧道对端均不可靠|排除整套自制 TLS。每条连接验证信任链和主机名，企业 CA 只属于所选配置。TLS 至少 1.2，旧网关提示并停止。见 [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465.html) 和 [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html)。兼容性必须实测|
|高|frontend/src/Vpn.tsx 232–233、291、374–376，internal/app/vpn.go 298–328，internal/app/settings.go 25–26、77，internal/profile/profile.go 124、342，internal/app/backup.go 18–60。订阅 URL、密码、长期密钥可能以明文存在于 0600 配置和备份。文件权限有保护，无法防同用户进程或外发备份|仅显式保存密码至钥匙串，备份剔除凭据。订阅原文和授权字段不进诊断|
|高|核 transport/easyconnect/gateway.go 75–78、109–155、256–267、338 可能将响应片段、私有地址或带会话的请求路径带入错误。核 adapter/outbound/easyconnect.go 293–295、401、476–481 记录错误及地址。zju-connect client/easyconnect/request.go 337–380、613–638 甚至输出自动口令和令牌|不透传服务器文本，不打印请求、口令、会话、节点密钥和任意错误。仅白名单错误码和汇总|
|高|核 adapter/outbound/easyconnect.go 130–158、176–184、433–447、494–499、539–544。应用配置或查询状态会触发登录，隧道无路由时返回 nil，无 DNS 时可能回退默认解析。核 transport/easyconnect/session.go 60–104、201 起自动重开流|授权与网络选择分离。状态只读，本地保护优先于模式、局域网与订阅。内网 DNS 和连接失败一律阻断。仅主动认证，断线不重播密码和口令|
|高|build/darwin/daemon.plist、internal/daemon/daemon_darwin.go 12–13、84–85、139–145。root 常驻运行整个内核，含旧服务清理。核 hub/route/server.go 192–199、344–361 使用 admin 组 0660 或非 root 0666 的 Unix 监听与空 API secret，普通进程稍后收紧至 0600，实际访问亦受父目录权限限制|不提供通用管理 HTTP 口、原 daemon、任意文件操作、旧服务清理、首启安装或长期 root 网络内核。只允许隔离 IPC 和最小网络操作|
|高|internal/sysproxy/sysproxy_darwin.go 13–30、86–94 设置所有网络服务，清理时直接关闭，未恢复旧值。与其他客户端并用可能破坏后来的选择|仅在明确操作时启用，快照和所有权比对后才恢复，冲突保留现状。实机改网另需授权|
|中|internal/app/activity.go 318–334 将用户设定的站点域名发给外部图标服务。internal/app/diagnose.go 300–343、383–405 有 DNS 泄漏测试与明文 IP 定位。frontend/src/Profiles.tsx 218–223 点击添加时读剪贴板|排除图标服务、明文定位、自动读取剪贴板和外部泄漏测试。只接受用户直接粘贴或指定文件|
|中|internal/profile/profile.go 248、417 接受 HTTP；internal/profile/merge.go 33–34、382–388 有主动过滤控制器与监听项。核 main.go 63–75 可读配置、密钥、脚本环境变量，common/cmd/cmd.go 42–44 支持命令解释器。这并不证明订阅可直接执行命令|仅 HTTPS 订阅，限制大小和重定向，类型白名单，解析并重建允许的节点、组和规则。拒绝脚本、控制端、路径、监听、证书跳过，不带入环境变量入口|
|中|internal/app/update.go 24、89–124、164–184 使用 GitHub 摘要，update_darwin.go 26–51 挂载替换。摘要来自同一渠道，未见绑定指定发布者。install.sh 13、222–308 涉及 Linux 下载镜像与可跳过校验。build/darwin/Taskfile.yml 95–105、.github/workflows/macos.yml 17–60 自动选择签名、导入证书并上传|全排除。仅本地构建，显式临时签名，离线核对散列和完整性。正式签名、公证与更新另行授权|
|低|frontend/src/App.tsx 76–85、Settings.tsx 89–95 持久化页面和主题；internal/app/activity.go 560–717 和 connectionmonitor.go 按应用、主机等统计。apps_darwin.go、netinfo_darwin.go 访问应用信息和本机网络标识|限制历史留存、导出和采集，禁止无用途设备上报，不采集全局剪贴板或扫描用户资料|

## 主动通信核查

|上游服务|触发与数据|Lanvia 决策|
|---|---|---|
|GitHub Releases、下载镜像、MetaCubeX 规则库及 UI|设置页查更新、安装或配置使用规则库时下载。核 config/config.go 594–609，component/updater/update_core.go 27–31|移除更新、镜像和自动规则库下载|
|gstatic、captive.apple.com、用户站点、Google 图标、miui、Cloudflare 测速|活动页每分钟测延迟，服务检查通常 60 秒，失败 15 秒或收敛期 5 秒。按需单测或传输测速数据。frontend/src/Activity.tsx 289–292、635，internal/app/activity.go 66–70、238–241，speedtest.go 17、106，coreservice.go 508|不随页面发请求，不发送用户域名。节点检查显式触发|
|ip-api.com、bash.ws、Apple 测试地址|出口变化、页面查询、诊断时发送 IP、请求标识或特制 DNS 子域。frontend/src/Activity.tsx 156–168、600；internal/app/diagnose.go 38、300–343、383|移除上述默认查询|
|223.5.5.5、1.12.12.12、doh.pub、配置解析器|按 DNS 需求发送查询名，internal/profile/merge.go 401、核 config/config.go 537|采用系统或明确配置 DNS，内网单独处理|
|订阅地址及 provider|添加、手动刷新及后台每 10 分钟检查到期。URL 可能携带访问令牌，internal/app/profileservice.go 818、internal/profile/profile.go 417|仅用户配置的服务，不接受远程执行或隐式嵌套拉取|
|VPN 网关、节点、最终目标|网关认证、获取资源、双流、每 60 秒保活、注销，节点按转发请求。核 transport/easyconnect/gateway.go 69–289、session.go 222 起|保留明确请求需要的通信，禁止自动登录|
|可选其他协议、遥测和崩溃|Tailscale 等可能连接各自控制面，未逐个审计其传递依赖。未发现所查主程序存在无关账号上传或内置崩溃上报的直接证据|不引入相关控制面、遥测与远程管理|

## 依赖与复用

- 主程序 go.mod 列 39 项，前端 lock 52 项均有 integrity，锁内许可 36 MIT、12 MPL-2.0、2 Apache-2.0、1 ISC、1 BSD-3-Clause，fsevents 标记安装脚本。内核 go.mod 140 项，protobuf 显式替换至 metacubex 分支。仅核对清单、校验条目和风险相关源码，未审遍全部传递代码。
- [Go 公告库](https://vuln.go.dev/) 快照时间 2026-12-16T21:59:06Z。按版本初筛，主程序依赖 1 条，内核依赖 18 条，含 x/net、dhcp、brotli、compress 等。该统计不含工具链且不等同可达漏洞。系统 Go 1.27.4 命中 6 个不同标准库公告，改用隔离且验哈希的 1.27.5 复核。GitHub 仓库公开安全公告查询未列出两份参考仓库的公告，不代表安全。uTLS 的 GHSA-pmc3-p9hx-jq96、GHSA-7m29-f4hw-g2vx、GHSA-rrxv-pmq9-x67r 按修复版本取 1.8.2，不使用浏览器模仿配置。
- Go 适合异步会话和独立协议库。Wails v3 beta 与 React 可以做高密度表格，但菜单栏独立口令窗、钥匙串、登录项、焦点及通知仍需原生桥接。选 SwiftUI、AppKit 和独立 Go 进程，按版本通过继承管道通信。新建自有状态、配置、分流和构建入口，不导入上游应用包、路由控制面或 UI。
- 对照 mihomo 规则结构、EZ4Connect 的 AuthDialogCoordinator、zju-connect 的网关挑战判断、Clash Verge Rev 的 profiles 和 connections、ShadowVPN 的引擎兼容矩阵。后两类 GPL/AGPL 及其嵌套不同许可需逐项识别。该阶段不复制这些实现。协议库和实际许可另见随工程交付的清单。
