# Lanvia（岚渡）应用更新与重启

## 怎样使用

**已安装 0.12.1 及以上版本的用户可在应用内直接升级到 0.13.8。** 更新时的重启方式取决于当前版本。
- **从 0.12.1 升级至 0.13.x 时**：实际执行更新重启的是正在运行的旧版 `0.12.1` 更新器，下载并校验完成后会在空闲状态下自动重启交接；
- **运行 0.13.0 及后续版本时**，下载并校验通过后，由你选择立即重启更新或稍后安装。重新检查时取消、断网或新包校验失败，应用会复核之前的就绪包，保留完好的旧包并丢弃损坏或失效的包。
- **从 0.13.8 起**，重新检查或准备重启期间，主窗口和菜单栏暂停接受重复的重启请求。在设置里点「取消重启」可保留校验通过的就绪包。安装交接已开始后无法再取消。

**后台网络服务有独立版本。** 0.13.8 沿用 0.13.4 的服务。升级后先检查已安装文件、签名身份和运行中的服务。服务匹配时无需重新安装。确需更新时，支持自动同步的服务会在空闲时验证并替换组件。交接期间请等检查完成。

首次安装、0.12.x 旧服务不支持自动同步，或自动同步后仍无法通过检查时，可在设置中手动安装或修复。修复前会再次核实，已恢复正常时无需授权。系统设置中的图标信息可以单独补齐，不影响使用。

**关于搜索中的重复应用**　升级由当前运行的版本执行。0.13.2 开始，更新器在准备和回退时使用私有目录存放应用内容，避免产生可被搜索到的临时版本。从旧版首次升级到 0.13.2 仍由旧更新器处理。

**首次安装或手动升级** 请打开[发布页](https://github.com/sayrain/lanvia/releases/latest)，下载 arm64 DMG。退出旧版，将 `Lanvia.app` 拖入 `/Applications` 或 `~/Applications`，推出镜像再从安装位置启动。升级时沿用原安装位置。

- 「设置 → 启动时自动检查更新」默认开启；关闭后仍可随时通过「Lanvia → 检查并更新…」或设置页手动检查。
- 重启更新前，请按提示关闭正在使用的 TUN、系统代理或企业 VPN，等待本地监听停止。只有提示代理待恢复或端口残留时，才需要到「设置 → 恢复系统代理」检查。旧版服务无法确认恢复时，必须无监听、无残留且只读核查确认代理已解除，才能手动重启更新。
- 自定义 Bundle ID 的构建不接入这里的更新渠道。自行修改源码并保留默认标识会继续跟随本项目的正式版本。

## 验证与恢复

1. 通过 [GitHub 最新版本附件](https://docs.github.com/en/repositories/releasing-projects-on-github/linking-to-releases)获取 [Lanvia-update.json](https://github.com/sayrain/lanvia/releases/latest/download/Lanvia-update.json)。使用 [URLSession 临时会话](https://developer.apple.com/documentation/foundation/urlsessionconfiguration/ephemeral)，最低 TLS 1.2，使用系统信任，不携带用户凭据、Cookie、设备标识或本机配置。最多三次重定向，限制 HTTPS 主机、端口、路径和仓库号。见[外部通信清单](SECURITY.md)。
2. 清单最多 16 KiB。用安装包内置公钥和 [CryptoKit Ed25519](https://developer.apple.com/documentation/cryptokit/curve25519/signing) 验证原始 payload，再解析其中的仓库号、应用身份、arm64、最低系统、文件名、长度、散列和版本。仅安装版本号和构建号都严格递增的版本。相同版本和构建号无需下载。仓库、下载域名、安装目标及任意脚本均不能由清单指定。
3. 根据已验签版本拼出固定 ZIP 路径。只接收签名声明的长度，最多 96 MiB。校验 ZIP 的 SHA-256 后才解压到同一应用目录下的私有临时目录。核对全部普通文件的相对路径、可执行标志、内容散列、应用元数据、更新公钥、签名标识与 CDHash。拒绝软链接、硬链接及不安全的权限。
4. 非特权助手仅接受正在运行的父进程从继承管道提供的事务标识。复核应用和清单，在主程序确认空闲并正常退出后，以 [renamex_np 的 RENAME_SWAP](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/rename.2) 交换两个应用目录。然后调用 [NSWorkspace](https://developer.apple.com/documentation/appkit/nsworkspace/openapplication%28at%3Aconfiguration%3Acompletionhandler%3A%29) 打开新版，不修改系统服务、路由或登录项。
5. 新版收到配套内核的首份有效状态后写入本次回执。助手核对上一版再清理。若无法启动或新版在确认前退出，助手会确认没有运行中的同标识实例，尝试原子恢复并打开旧版。自动检查会跳过刚失败的构建，可手动重试。若新版仍在运行却 60 秒没有回执，可能正在等待系统授权。助手不强制终止它，保留同目录 `.lanvia-update-<UUID>` 内的上一版。不要在安装过程中手动移除临时目录。
6. 恢复只涉及应用文件。升级前建议备份配置。数据格式、钥匙串、网络服务的签名要求及授权可能随版本变化。出现问题时先退出应用、保全资料、核对当前版本及备份，再按[安装与回退](INSTALL.md)处理。不要用不受信任的旧版读取新数据。

当前源码中的更新器保留 ZIP 里的 `Lanvia.app/` 结构以兼容旧客户端，解压时直接写入私有目录中的 `payload`。原子交换后，同一路径保存待确认的旧版。下次启动仅检查本应用记录的、尚未交给安装助手的暂存目录，跳过已被助手接手、带回执或有额外文件的目录。首次从旧版升级时仍由已安装的旧版更新器执行交接。

**初次安装的信任边界**　更新签名只保护已信任安装包之后的更新链。发布版使用项目固定证书 `Lanvia Code Signing`，未使用 Apple Developer ID 签名，未经过 Apple 公证。请核实首次下载的来源。若系统阻止打开，保留系统保护，选择自行审查构建或等待已公证版本。同一站点提供的 SHA-256 便于检查传输完整性，无法独立证明发布人身份。

## GitHub 发布附件

**离线模块包 `lanvia-*-modules.zip` 仅保留在本地完整交付目录，不上传到 GitHub。** 每版仅上传以下 7 个附件，文件名中的 `<版本>` 取自 `brand.json`，不带前缀 `v`。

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
export PYTHONDONTWRITEBYTECODE=1
version="$(python3 -c 'import json; print(json.load(open("brand.json"))["version"])')"
delivery="../Lanvia-$version"
release="../GitHub-v$version"
python3 tools/notices.py
make GOPROXY=off dmg
make GOPROXY=off update-checks update-test
make GOPROXY=off native-test
make GOPROXY=off measure-test
python3 tools/captures.py
make GOPROXY=off release-check artifacts-test update-verifier
python3 tools/deliver.py "$delivery"
python3 tools/package_update.py "$LANVIA_SIGNING_KEY_FILE" "$release"
.build/verify-update dist/Lanvia.payload "$release"
python3 tools/release_files.py "$delivery" "$release"
```

- `LANVIA_SIGNING_KEY_FILE` 是仓库外的密钥**文件路径**。签名工具使用现有的 32 字节 Ed25519 私钥，验证所有者、仅本人可读的权限、文件类型、链接数及与应用内公钥的匹配关系。它只输出签名。私钥不随源码、安装包和发布附件提供。应保留独立的加密离线备份。不要把密钥放进代码、环境变量值、日志或发布目录。
- 发布者用相同的密钥签名后续版本。当前不允许清单单方更换公钥。若私钥丢失或泄露，请暂停发布、公布处置说明，使用独立可信渠道重新分发内置新公钥的版本。新密钥不能单独为旧版签署更新。
- 仅向 [sayrain/lanvia](https://github.com/sayrain/lanvia) 发布。标签为 `v<版本>`，精确指向已审核源码。只从 `$release` 目录选取上表的 7 个附件上传，核对文件名、长度和摘要后再发布。保留 `$delivery` 供本地离线重建。发布脚本只生成文件，不上传。
- 发布后用 `.build/verify-update dist/Lanvia.payload --online` 走应用的真实下载与验证路径。它以较旧的版本号检查可升级性，同时核对同版本跳过下载，解压到隔离目录并比对当前构建，不替换或启动应用。安装、自动重启和回退使用 `tests/update.py` 的一次性独立身份演练。
