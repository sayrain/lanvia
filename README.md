# Lanvia（岚渡）0.10.0

![叠岚原版图标](assets/App/Lanvia.iconset/icon_32x32@2x.png)

Apple Silicon 版 macOS 原生网络客户端。日常按本地规则与订阅智能分流国内外网站与局域网，外出需要访问公司内网时手动连接企业 VPN，连接后自动让公司网络范围与网关授权范围走企业隧道。首页直观呈现「系统代理」与「TUN」双接管开关与四路网络协同状态。

**[下载 macOS ARM64 安装包](https://github.com/sayrain/lanvia/releases/download/v0.10.0/Lanvia-0.10.0-arm64.dmg)**　·　[版本说明、源码和校验值](https://github.com/sayrain/lanvia/releases/tag/v0.10.0)

适用于 macOS 15 及以上的 Apple Silicon Mac。当前应用使用 ad hoc 临时签名，尚无 Developer ID 签名和 Apple 公证；首次打开按 macOS 安全提示核对来源即可。

**0.9.2 起支持[启动自动更新](docs/UPDATES.md)。** 已安装 0.9.2 / 0.9.3 的用户可直接检查并自动升级到 0.10.0。首次安装或从 0.9.1 及更早版本升级，请先将应用复制到可写的「应用程序」目录。启动后默认检查本仓库正式版本，验签通过后在空闲时自动安装并重启，可在设置中关闭，不收集遥测。

**0.10.0 · 构建 13**　全新原生 macOS 界面与毛玻璃菜单栏控制中心，支持全应用 80%–150% 等比缩放；系统代理独立直开与 TUN 免密接管；默认锁定代理固定 IPv4 出口（防止 IPv6 随机池漂移触发风控）与 WebRTC / DNS 零泄漏防线；支持 EasyConnect 手动验证码重发与可选旧版数据隧道（TLS 1.1）兼容，并内置[订阅检查与严格证书验证](docs/USAGE.md#检查与处理)、[策略冲突预览和本地例外](docs/USAGE.md#处理策略冲突)。

## 国外网站走哪个节点

「分流预览」用具体的域名与 IP 演算当前规则。下图中，国外网站示例选中了订阅里的大阪节点，国内和局域网示例直连。不同订阅、例外规则或策略组选择会改变结果。点「查域名或 IP」离线预判，点「实际连接」确认已接管请求的最终出口。

![原生总览，来自隔离模拟数据](docs/gallery/frames/full-overview.png)

## 菜单栏

![系统下拉菜单，使用模拟订阅](docs/gallery/frames/panel.png) ![深色下拉菜单](docs/gallery/frames/dark-panel.png)

点菜单栏图标可查看速率、选择节点、切换系统代理或 TUN，也可以连接 VPN，输入动态口令或本次收到的验证码。按 Esc 收起菜单。

**关闭主窗口后，Lanvia 继续在菜单栏运行。** 程序坞图标临时隐藏，系统代理、TUN 和 VPN 保持当前状态。选「打开主窗口」后按原设置恢复图标。要退出并释放网络接管，请选「退出 Lanvia」或按 ⌘Q。

## 开始使用

1. 按[安装与卸载](docs/INSTALL.md)核对交付文件。0.9.1 及更早版本需手动安装一次。初次启动不改系统代理、DNS、路由或登录项，不注册网络服务。
2. 在「订阅」选择自己的 Clash 文件或 HTTPS 订阅，检查兼容性预览与当前策略。「分流规则」可单独导入规则并映射到已有策略组。保存不会修改源文件。
3. 在「企业 VPN」添加 HTTPS 网关，核对证书信任及公司范围。可直接连接，在应用内输入账号密码。按网关要求输入手机令牌口令或已收到的一次性验证码。手动验证无需长期 TOTP 密钥。
4. 仅经过 Lanvia 的流量使用上述分流。启用接管前须先核对当前网络和其他客户端，详见[使用方法与示例](docs/USAGE.md)。**VPN 未连接或断开后，普通规则可能把公司域名交给外部解析器或订阅节点。** 如某个目标绝不能经过订阅节点，请为它添加明确的本地规则。
5. 在「窗口」菜单选择 80% 至 150% 的等比例缩放，⌘+ 放大，⌘− 缩小，⌘0 复原。⌘1 至 ⌘9 切换页面，⌘, 打开设置，⌘W 关闭当前窗口。

[原生窗口浅深色对照](docs/gallery/index.html#otp-input) · [交互原型](design/index.html) · [设计取舍与调研](design/README.md)

## 验收和维护

|需要了解|文档|
|---|---|
|版本与当前能力|[更新记录](CHANGELOG.md) · [六阶段记录](docs/PLAN.md) · [实测和未验证项目](docs/TEST-REPORT.md)|
|数据、权限和风险|[安全、隐私与通信清单](docs/SECURITY.md) · [只读源码审查](docs/REFERENCE-AUDIT.md)|
|技术边界|[架构及协议差异](docs/ARCHITECTURE.md) · [开发、离线构建与测试](docs/DEVELOPMENT.md)|
|来源与分发|[来源与复用记录](THIRD_PARTY.md) · [依赖声明](docs/ThirdPartyNotices.txt) · [SBOM](docs/SBOM.cdx.json) · [发布前检查](docs/RELEASE-CHECKLIST.md)|

v0.9.3 已发布的离线 Go 模块包保留。**后续版本只在本地完整交付目录保留离线模块包，供离线重建，不再上传到 GitHub。** 仅拿到公开源码时，运行 `make deps` 按 `go.mod` 和 `go.sum` 获取并校验依赖，再运行 `make GOPROXY=off build`。详见[两种构建方式](docs/DEVELOPMENT.md)和[公开附件清单](docs/UPDATES.md#github-发布附件)。

应用代码按 [GPL-3.0-only](LICENSE) 提供。第三方模块、字体与规则数据遵循各自许可。本项目为独立实现，与其他客户端及 VPN 厂商无官方关系。
