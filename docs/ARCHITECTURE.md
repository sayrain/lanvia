# Lanvia（岚渡）架构和支持范围

## 运行边界

```text
主窗口 / 状态栏 / 独立认证窗          用户选择的文件、系统钥匙串
              ↕                                  ↕
              Lanvia · AppKit + SwiftUI · 当前用户
                 ↕ 继承管道                ↕ 独立管道
              lanvia-core              lanvia-proxy
       引擎 / 会话 / 统计 / 配置        系统代理快照与恢复
                 ↕ 受限 XPC
              lanvia-network · 可选、按需授权
              utun 描述符 / 临时 DNS / 路由
```

主程序与 Go 内核不以管理员身份运行。菜单栏、窗口与独立认证由同一个 `Core` 实例驱动。内核的 `Engine` 串行处理命令、网络结果与会话变更，发布配置快照和独立流量事件。预览、规则修订号、任务标记及认证挑战均有有效范围。耗时下载和握手在后台执行。流量监控按可见页面请求摘要或分页明细，隐藏且没有速率显示时停止不必要的采样。

应用更新使用独立于网络内核的 [HTTPS 下载和签名验证流程](UPDATES.md)。主程序通过匿名管道把本次随机标识交给同一用户运行的 `lanvia-update`。助手只从父应用位置推导更新目标，不提供后台服务、通用执行或提权入口。网络和认证任务结束后，主进程退出，由助手替换并重启。

主程序只从本包固定路径寻找组件，按标识、签名要求和随应用封装的 CDHash 验证。只传递必要环境。内核使用 `--stdio`，逐行 JSON，首帧检查版本与 API，响应按请求票据对应。没有通用 HTTP 管理端口、Wails 桥或可执行订阅脚本。独立 CLI 不接管运行中的应用。深链接仅允许 `lanvia://open`、`lanvia://vpn`、`lanvia://subscriptions`、`lanvia://rules`、`lanvia://settings` 等已列举的页面，拒绝用户信息、查询参数和片段，不导入、不登录。

|目录|职责|
|---|---|
|`mac`|原生页面、菜单、弹窗、字体、等比布局、钥匙串、系统交互和 IPC|
|`mac/UpdateKit.swift`、`mac/UpdateDownload.swift`、`mac/ApplicationUpdater.swift`、`helper/UpdateHost.swift`|版本检查、下载约束、签名校验、安装、重启及失败恢复|
|`cmd/lanvia-core`、`internal/engine`|启动、序列化状态、预览与更新、会话协调、数据查询|
|`internal/vpn`|EasyConnect 门户、挑战、TLS 通道、资源、内网 DNS、WireGuard|
|`internal/policy`、`internal/catalog`|有序匹配、公司范围索引、协议适配、组与订阅|
|`internal/forward`、`internal/capture`|回环 TCP 入口、TUN 数据包、Fake-IP、统一出口与连接回收|
|`internal/observe`、`internal/store`|会话级日志与统计、加密配置、回滚和备份|
|`helper`|用户级代理恢复组件以及可选的有限权限网络服务|
|`internal/lab`、`tests`|回环模拟网关、原生与浏览器验收、隔离恢复及打包测试。模拟网关不链接到产品|
|`design`、`assets`、`tools`|离线交互原型、图形字体、构建与交付工具|

## 转发与解析

```text
系统代理 → 127.0.0.1 监听 ─┐
TUN → 包栈 / 解析 Fake-IP ─┴→ 目标规范化与进程归属 → 有序策略
                                    ├→ 直连或拒绝
                                    ├→ 组选择 → 节点传输
                                    └→ 当前企业隧道 → 企业 DNS、授权资源
                              在一次逻辑连接边界记录收发
```

- 系统代理开关管理内部监听及系统配置归属。监听端口默认由系统分配，关闭时先释放系统配置再停监听。设置冲突或恢复未完成会保留恢复入口。停止某个入口不主动关闭其他入口的独立连接。
- TUN 通过可选服务准备虚拟接口并读取物理路径，内核加载包栈后才申请提交。服务只接受约定动作。固定地址与两族各两条半区路由由服务生成。内核检查路由表及默认 DNS。底层连接绑定原物理接口，避免节点、网关和上游 DNS 套回本隧道。主要接口变化、授权失败、路由冲突或无法确认 DNS 时停止相应接管并报告。离线时只为显式要求 VPN 的 IP 规则预留保护，普通公司范围随连接状态变化。连接前检查已知手动范围，正式启用隧道前重新核对本次网关授权。更具体的已有系统路由、加密 DNS、特殊接口或应用自带隧道可能绕过接管。
- Fake-IP 地址池为 `198.18.0.0/15` 和 `fd7a:6c61:6e76:6961::/96`。DNS 在内存中建立双栈同名映射，容量 131,064 个名字，TTL 20 秒。实际连接时重查当前规则及会话。无法反查的合成地址拒绝外发。使用真实保留网段的网络可能冲突。
- 对域名、后缀、进程、前缀分别建索引，竞选依据是原有顺序。地址范围及关键字另行匹配。企业策略先看本次有效授权。VPN 离线不使用历史资源改变普通规则。显式指定 VPN 的规则离线时阻断。实际命中规则、代理组和节点分别记录。套接字归属基于当前用户的协议与两端地址端口，查不到时显示未知。无法保证对共享进程、短连接、跨用户及未连接 UDP 完整归属。
- EasyConnect 保持同一门户会话，按 `NextAuth` 和 `NextService` 判断是否需要令牌。通过后关联会话、读取资源、申请虚拟地址并建立控制、收、发三个 TLS 通道。内网域名在隧道里解析。公司范围与网关许可重叠时检查协议、端口和解析后的数字地址。连接更替会重新判断现有流，避免无关连接被统一切断。
- 观察层只计一次逻辑载荷，不合并系统计数器或服务商套餐数据。设置按版本解码，映射旧结构，拒绝未知版本。网络配置保存前检查并编译，成功后替换当前状态。配置损坏恢复上一版时暂停网络，核对公司范围后恢复。缩放仅更新展示偏好，保留预览、规则修订和可回滚的网络状态。

## 协议与功能差异

参考快照的能力来自[对应版本说明](https://github.com/ryanzhangtianran/Connaio/blob/84d4e5172b68a7b4af22a3ba24c5778a8ef4bf44/README.md)。本版不依赖该客户端或其内核。以下列的是实现边界，验证层级见[测试报告](TEST-REPORT.md)。

|能力|本版支持|边界|
|---|---|---|
|EasyConnect|密码、服务端要求的手动令牌、可选临时 TOTP、TLS 1.2/1.3 隧道|不接受 TLS 1.1、RC4、跳过证书、过小 RSA、公网跳转或未识别挑战。未实现图形验证码、短信、硬件证书、SAML/浏览器 SSO、终端合规组件。网关差异可能阻止登录或建链|
|WireGuard|单对端、用户态包栈、双栈地址、允许网段、企业 DNS、握手验证、可选保活|不支持完整配置文件指令、多对端、系统脚本或默认路由|
|其他 VPN|多个独立配置，同一时间一个活动会话|未集成锐捷、OpenVPN、Tailscale、客户端反向隧道、自动 SSH 部署或位置识别|
|Clash 数据|YAML 中的 `proxies`、`proxy-groups`、`rules` 与单独规则映射|仅白名单子集，不执行脚本、控制面、供应商下载、外部规则包、监听、嗅探或 DNS 覆写。不保证兼容任意现有订阅|
|节点传输|HTTP CONNECT、HTTPS、SOCKS5、Shadowsocks AEAD、Trojan TLS、VMess、VLESS TLS。受限 WSS 路径和 Host|带口令的 HTTP/SOCKS 要求 TLS。无 Reality、gRPC、QUIC 型节点、多路复用或任意插件。UDP 需节点显式允许且协议与实现支持，SOCKS5 UDP 限同对端无认证中继|
|规则|DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、IP、IP-CIDR、IP-CIDR6、IP-RANGE、PROCESS-NAME、GEOSITE/CN、GEOIP/CN、MATCH 和合适的 no-resolve|域名库和 CIDR 列表为离线快照。无完整全球地理库、进程祖先、任意正则或逻辑规则语言|
|策略|select、url-test、fallback，手动单测与批量首跳测速|以用户触发的样本和建连结果排序，不访问组内的自动测速网址，不承诺业务会话能无缝切换|
|应用范围|Mac 桌面、独立菜单栏、可选通知与全局快捷键、限定 CLI|没有局域网公开代理、出口 IP 定位、在线规则库更新、远程管理、反馈上传或自动发布|

协议兼容字段可能使用 `TWFID`、`L3IP`、`EasyConnect_windows` 等既有值。它们用于与网关通信，不代表产品来源或厂商认证。节点传输的公开参考包括 [Trojan 协议](https://trojan-gfw.github.io/trojan/protocol.html)、[Go WebSocket 库](https://pkg.go.dev/golang.org/x/net/websocket) 和 [Mihomo 规则](https://wiki.metacubex.one/config/rules/)。
