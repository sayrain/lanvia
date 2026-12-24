# Lanvia（岚渡）来源与复用记录

基准日为 2026-12-24。版本 0.13.4。应用代码以 [GPL-3.0-only](LICENSE) 提供。第三方权利声明、上游协议名称和可识别的原始模块路径按实际用途保留。没有将他人实现署为自有代码。

## 只读参考

[快照清单](docs/snapshots.json)包含仓库、版本、提交、归档地址、文件数与本地 SHA-256。[初审](docs/REFERENCE-AUDIT.md)记录代码位置、数据流和处置理由。参考快照保留在工作区单独目录，不进入构建输入、交付源码或模块包。

|项目、版本|根目录所见许可|参考范围与边界|
|---|---|---|
|Connaio v2.5.10、v2.5.11|GPL v3|对比桌面交互、认证配置、服务、更新及构建。以带 Mac 产物的 v2.5.10 为主。没有转用主程序、界面、工作流、清理或更新脚本|
|connaio-core 9b605905f31ffc14580cb6938ef24c8606b8ac2d|GPL v3|核对两版共同的 gitlink、协议字段、资源和认证流程。独立实现门户、会话、策略和转发，不引入其自制 TLS 或服务代码|
|Mihomo v1.19.35|GPL v3|规则、策略组、配置格式和代理能力对照，不链接整个内核|
|zju-connect v1.3.1|AGPL v3|只读比对挑战与网关交互，不复制实现或链接程序|
|EZ4Connect v1.9.1|GPL v3|手动口令与窗口协调参考，不使用其安装器或应用代码|
|Clash Verge Rev v2.6.0|GPL v3|订阅、连接、模式和菜单栏任务对照。未导入其服务或配置文件|
|dsanying/VPN v0.4.7|根目录 MIT，含上游及其他组件|只读比较引擎与平台兼容性，不采用嵌套二进制、品牌和安装逻辑|

上表只描述相应快照的根许可。各项目内部依赖、附带资源及特殊声明要单独评估。本版没有采用这些仓库的发行二进制。工程保留 GPL 许可正文。分发前请逐项核对 [GPL v3 原文](https://opensource.org/license/gpl-3-0)及各依赖许可，确认对应源码、许可和构建材料的提供方式。

## 实际编译的依赖

[软件物料清单](docs/SBOM.cdx.json)按 CycloneDX 1.6 记录 Go 版本、16 个链接模块、2 份离线地域数据和 Google Sans。每个运行时模块列出实际版本、SPDX 许可、来源地址、归档 SHA-256、Go h1 校验值。[第三方声明](docs/ThirdPartyNotices.txt)收录对应的许可与版权文本。二者随应用放在 `Contents/Resources`。`go.mod` 与 `go.sum` 固定模块。本地离线模块包保留从代理取得的源代码压缩包、元数据和模块声明。

离线模块包仅在本地完整交付目录中保留。使用公开源码时，可按[开发说明](docs/DEVELOPMENT.md)运行 `make deps` 获取并校验对应依赖，也可查阅 SBOM 中各模块的源码归档链接。

以下库均以所列清单中的原版源码构建，没有直接改写依赖。适配逻辑放在 Lanvia 自有包中。

|范围|使用的组件|处理|
|---|---|---|
|用户态网络栈|metacubex/mipstack|对接虚拟设备、应用侧 TCP/UDP 与企业隧道|
|代理传输|sagernet/sing、sing-shadowsocks、sing-vmess|由独立适配层使用支持的协议功能|
|企业网络|refraction-networking/utls、pquerna/otp、wireguard|TLS 握手扩展、可选动态口令、单对端 WireGuard|
|数据与网络基础|go.yaml.in/yaml/v3、x/crypto、x/net、x/sys、x/text|数据解析、KDF、标准网络扩展、系统和文本处理|
|间接依赖|andybalholm/brotli、boombuler/barcode、gofrs/uuid/v5、klauspost/compress|实际链接依赖树，以 SBOM 为准|

主程序与辅助程序使用 Apple SDK、标准 Swift 和 C 工具链。内核通过 macOS 的 CoreFoundation 与 CFNetwork 查询订阅域名适用的系统代理，不捆绑第三方代理客户端。未随包重分发 Apple SDK 或系统字体。额外的 PostgreSQL、Chrome、Node.js 与漏洞检查器只用于本地测试，未链接进应用。Go 工具链使用官方 arm64 归档，版本与校验见[开发说明](docs/DEVELOPMENT.md)。

## 字体、图标和离线数据

- [Google Sans](https://github.com/google/fonts/tree/d4eb04601981780781306966afb88e876652bab4/ofl/googlesans) 14.000，OFL-1.1。正体可变字体内容未修改，仅更名为 `GoogleSans.ttf`。[来源和散列](assets/Fonts/source.json)及[许可](assets/Fonts/OFL.txt)随包提供。以进程范围注册，不下载或安装系统字体。中文使用本机苹方。
- B「叠岚」和菜单栏模板由用户提供。[B 原版 SVG](assets/App/B-Lanvia.svg)仅按比例导出 PNG 与 ICNS。[状态表](assets/Menu/states.csv)与 20 组 18 pt 模板的 1×、2× 和 SVG 直接取用。原始选定文件共 83 份，见[逐文件散列](assets/sources.json)。原始压缩包 SHA-256 分别是 `cca578aefc9e42366c51c26f9accc9c17188a76ab77ffb2165f0ff1999a22798`（Lanvia-SVG.zip）和 `c7821ce1d64d73d7835f69848bc4b84784b41a068f6af9a6ef3490e8006d913d`（Lanvia-MenuBar.zip）。未带入其他图稿。对外分发前核对图标再发行范围。
- [domain-list-community](https://github.com/v2fly/domain-list-community/tree/a66d7331c93a0268eb9517b57ca288d1e05f9722) 与 [china-operator-ip](https://github.com/gaoyifan/china-operator-ip/tree/7d63891590b4c2547c00cdaacc9870c8f2f42599) 使用 MIT 许可。展开国内分类、处理引入属性、排除非目标项与不支持的表达式，整理出 8,690 条域名和 5,423 条双栈前缀。`internal/policy/region/sources.json` 记录输入提交、来源、日期、跳过数、加工内容与输入输出散列。两份原始许可保留在该目录并随产品声明分发。

- IP Geolocation by [DB-IP](https://db-ip.com/)。[IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) 2026-12 按 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) 分发。Lanvia 将 CSV 中 IPv4 与 IPv6 地址段转换为二进制区间终点和国家码，仅用于检测结果展示。[来源与散列](internal/engine/country/source.json)随源码提供。可将对应压缩文件保存在本地，运行 `python3 tools/countries.py dbip-country-lite-2026-12.csv.gz` 重建索引，再运行 `python3 tools/notices.py` 更新声明。

## 保留的引用

历史名称仅在参考审查、来源、设计研究和检测旧标识的测试中使用。保留的技术标识包括原始 Go 导入路径、SNI 和协议字段、网关专用的客户端标识、上游许可文本、公开资料链接，以及已固定散列的离线地域表中的域名。地域表中的单个统计服务域名是分类数据，没有作为请求目标写入产品代码。无上游同步、升级器、镜像、旧服务卸载或发布渠道。
