# Lanvia（岚渡）应用更新与重启

## 怎样使用

**已安装 0.10.2 至 0.10.6 可直接自动升级到 0.10.7（构建 20，固定代码签名证书正式版）。** 保持启动自动更新开启，或在「Lanvia」菜单选择「检查并更新…」。升级至 0.10.7 后配置主密钥与记住的 VPN 凭据将自动平滑迁入本机 `0600` 加密存储，此后所有版本升级全程零钥匙串弹窗；首次安装一次签名证书与系统级后台网络服务后，后续升级也无需重复修复服务。0.10.1 及更早版本请先手动安装一次本版 DMG。

**从 0.9.1 或更早版本升级，先手动安装一次。** 打开[发布页](https://github.com/sayrain/lanvia/releases/latest)，选 arm64 的 DMG。退出旧版后将 `Lanvia.app` 复制到当前用户可写的 `/Applications` 或 `~/Applications`，从复制好的应用启动。保留原名，避免从只读磁盘镜像、下载目录或符号链接运行。更新程序不请求管理员权限。

从 0.9.2 开始，每次启动收到内核首份状态时会自动检查。没有可见窗口时从访达重新打开应用也会检查，60 秒内合并重复操作。没有更新时只取一次小型清单。有可用更新时会自动下载、校验、安装并重启，无需逐次点确认。macOS 仍可能要求授权。启动更新和订阅刷新是独立功能。

- 「设置 → 启动时自动更新」默认开。关闭后不会再自动检查。此偏好存于本机，不随订阅、备份或 VPN 配置导入。
- 「Lanvia → 检查并更新…」或「设置 → 检查并更新」会主动执行相同流程，即使已关闭自动检查。
- 系统代理、TUN、VPN、登录和口令、活跃连接、网络任务、设置恢复、编辑或菜单操作尚未结束时先等待。关闭主窗口后应用继续在菜单栏运行，已开启的网络接管仍会让更新等待。回到空闲状态后，应用在重启前给出提示并再次确认状态。
- 可以在交接前选择「稍后更新」或在设置点「取消」。已进入替换阶段时请等应用重新打开。下载或校验失败时继续使用当前版本，可查看设置中的原因。
- 自定义 Bundle ID 的构建不接入这里的更新渠道。自行修改源码并保留默认标识会继续跟随本项目的正式版本。

## 验证与恢复

1. 通过 [GitHub 最新版本附件](https://docs.github.com/en/repositories/releasing-projects-on-github/linking-to-releases)获取 [Lanvia-update.json](https://github.com/sayrain/lanvia/releases/latest/download/Lanvia-update.json)。使用 [URLSession 临时会话](https://developer.apple.com/documentation/foundation/urlsessionconfiguration/ephemeral)，最低 TLS 1.2，使用系统信任，不携带用户凭据、Cookie、设备标识或本机配置。最多三次重定向，限制 HTTPS 主机、端口、路径和仓库号。见[外部通信清单](SECURITY.md)。
2. 清单最多 16 KiB。用安装包内置公钥和 [CryptoKit Ed25519](https://developer.apple.com/documentation/cryptokit/curve25519/signing) 验证原始 payload，再解析其中的仓库号、应用身份、arm64、最低系统、文件名、长度、散列和版本。仅安装版本号和构建号都严格递增的版本。相同版本和构建号无需下载。仓库、下载域名、安装目标及任意脚本均不能由清单指定。
3. 根据已验签版本拼出固定 ZIP 路径。只接收签名声明的长度，最多 96 MiB。校验 ZIP 的 SHA-256 后才解压到同一应用目录下的私有临时目录。核对全部普通文件的相对路径、可执行标志、内容散列、应用元数据、更新公钥、签名标识与 CDHash。拒绝软链接、硬链接及不安全的权限。
4. 非特权助手仅接受正在运行的父进程从继承管道提供的事务标识。复核应用和清单，在主程序确认空闲并正常退出后，以 [renamex_np 的 RENAME_SWAP](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/rename.2) 交换两个应用目录。然后调用 [NSWorkspace](https://developer.apple.com/documentation/appkit/nsworkspace/openapplication%28at%3Aconfiguration%3Acompletionhandler%3A%29) 打开新版，不修改系统服务、路由或登录项。
5. 新版收到配套内核的首份有效状态后写入本次回执。助手核对上一版再清理。若无法启动或新版在确认前退出，助手会确认没有运行中的同标识实例，尝试原子恢复并打开旧版。自动检查会跳过刚失败的构建，可手动重试。若新版仍在运行却 60 秒没有回执，可能正在等待系统授权。助手不强制终止它，保留同目录 `.lanvia-update-<UUID>` 内的上一版。不要在安装过程中手动移除临时目录。
6. 恢复只涉及应用文件。升级前建议备份配置。数据格式、钥匙串、网络服务的签名要求及授权可能随版本变化。出现问题时先退出应用、保全资料、核对当前版本及备份，再按[安装与回退](INSTALL.md)处理。不要用不受信任的旧版读取新数据。

**初次安装的信任边界**　更新签名只保护已信任安装包之后的更新链。当前应用采用 ad hoc 签名，没有 Developer ID 和 Apple 公证。请核实首次下载的来源。若系统阻止打开，保留系统保护，选择自行审查构建或等待已公证版本。同一站点提供的 SHA-256 便于检查传输完整性，无法独立证明发布人身份。

## GitHub 发布附件

**v0.9.3 之后的版本只在本地完整交付目录保留 `lanvia-*-modules.zip`，不上传到 GitHub。** 已发布的 v0.9.3 保留原有 8 个附件（含校验文件），不删除或替换。

后续每版只上传以下 7 个附件，文件名中的 `<版本>` 取自 `brand.json`，不带前缀 `v`。

|用途|附件|
|---|---|
|手动安装|`Lanvia-<版本>-arm64.dmg`|
|自动更新|`Lanvia-<版本>-arm64.zip`、`Lanvia-update.json`|
|项目源码|`lanvia-<版本>-source.zip`|
|依赖清单与声明|`SBOM.cdx.json`、`ThirdPartyNotices.txt`|
|公开校验文件|`SHA256SUMS`|

公开的 `SHA256SUMS` 只列其余 6 个附件，不列自身、离线模块包或 GitHub 自动生成的源码归档。本地完整交付目录有独立的校验文件，覆盖离线模块包等本地交付内容。两种构建方式见[开发说明](DEVELOPMENT.md)。

## 维护者发布步骤

在[开发文档](DEVELOPMENT.md)指定的构建环境中同步修改 `brand.json` 的版本、构建号及 `design/package.json` 的版本。使用三段十进制版本号，拒绝前导零和预发布后缀。检查最低系统要求、依赖许可、更新兼容性、用户文档及[发布清单](RELEASE-CHECKLIST.md)。确认版本号和构建号均高于上次发布，两个输出目录均尚不存在。

```sh
version="$(python3 -c 'import json; print(json.load(open("brand.json"))["version"])')"
delivery="../Lanvia-$version"
release="../GitHub-v$version"
python3 tools/notices.py
make GOPROXY=off dmg
make GOPROXY=off update-checks update-test
make GOPROXY=off native-test
make GOPROXY=off measure-test
python3 tools/captures.py
make GOPROXY=off release-check update-verifier
python3 tools/deliver.py "$delivery"
python3 tools/package_update.py "$LANVIA_SIGNING_KEY_FILE" "$release"
.build/verify-update dist/Lanvia.app "$release"
python3 tools/release_files.py "$delivery" "$release"
```

- `LANVIA_SIGNING_KEY_FILE` 是仓库外的密钥**文件路径**。签名工具使用现有的 32 字节 Ed25519 私钥，验证所有者、仅本人可读的权限、文件类型、链接数及与应用内公钥的匹配关系。它只输出签名。私钥不随源码、安装包和发布附件提供。应保留独立的加密离线备份。不要把密钥放进代码、环境变量值、日志或发布目录。
- 发布者用相同的密钥签名后续版本。当前不允许清单单方更换公钥。若私钥丢失或泄露，请暂停发布、公布处置说明，使用独立可信渠道重新分发内置新公钥的版本。新密钥不能单独为旧版签署更新。
- 仅向 [sayrain/lanvia](https://github.com/sayrain/lanvia) 发布。标签为 `v<版本>`，精确指向已审核源码。只从 `$release` 目录选取上表的 7 个附件上传至草稿，核对文件名、长度和摘要后再发布。保留 `$delivery` 供本地离线重建。保持已发布版本和附件不可变。发布脚本只生成文件，不上传。
- 发布后用 `.build/verify-update dist/Lanvia.app --online` 走应用的真实下载与验证路径。它以较旧的版本号检查可升级性，同时核对同版本跳过下载，解压到隔离目录并比对当前构建，不替换或启动应用。安装、自动重启和回退使用 `tests/update.py` 的一次性独立身份演练。
