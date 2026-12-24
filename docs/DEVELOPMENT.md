# Lanvia（岚渡）开发与离线构建

## 工具链

- 本次为 Apple Silicon、macOS 27.3、Command Line Tools、Swift 6.4.4（Swift 5 语言模式）、macOS SDK 27.3、Python 3.11 或更高版本。默认构建目标为 `arm64-apple-macosx15.0`。需要 `xcrun`、`codesign`、`iconutil`、`SetFile` 与 `hdiutil`。界面源代码在 `mac`，无需 Xcode 项目文件或 npm 安装。
- Go 1.27.5。取自 [Go 官方版本列表](https://go.dev/dl/) 中的 `go1.27.5.darwin-arm64.tar.gz`，本次归档 SHA-256 为 `fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0`。使用独立目录，不覆盖系统安装。工具链、Apple SDK、Python 及可选测试软件不在模块包中。
- `tools/build.py` 为 macOS 开启 cgo。`internal/engine/feedproxy_darwin.go` 通过 CoreFoundation 和 CFNetwork 查询系统代理。其他平台或关闭 cgo 时无法使用这条[订阅下载路径](SECURITY.md#订阅下载与本机代理)。
- 只运行浏览器验收时需要 Node.js 和本机 Chrome，本次 Node.js 26.13。可用环境变量 `CHROME` 指定浏览器可执行文件。测试使用临时用户目录及匿名调试管道，禁用外部解析。

## 从公开源码构建

GitHub 发布附件不包含离线模块包 `lanvia-*-modules.zip`。仅下载项目源码时，先对照同版公开 `SHA256SUMS` 核对 `lanvia-<版本>-source.zip`，解压后进入 `lanvia` 目录。

```sh
make deps
make GOPROXY=off build
```

`make build` 将已签名的构建结果放在 `dist/Lanvia.payload`，可直接核对签名和文件树。需要安装时使用 `make dmg` 生成安装镜像。测试请使用下列 Make 目标，避免在下载目录、项目目录或其他工具的临时目录手工复制和启动 `Lanvia.app`。

`make deps` 按 `go.mod` 指定的版本下载依赖，依据 `go.sum` 校验，并运行 `go mod verify`。缺少模块时需要联网，默认使用 `https://proxy.golang.org`。依赖准备好后可离线构建。各模块的源码地址与校验值见[软件物料清单](SBOM.cdx.json)。

## 从本地完整交付离线重建

本地交付保留同版源码包和离线 Go 模块包。先在只含一个版本的完整交付目录执行 `shasum -a 256 -c SHA256SUMS`，使用该目录自己的完整校验文件。下列命令在全新临时目录中解开两份压缩包并使用空模块与构建缓存。准备好上述工具链后，重建无需联网、Git、SSH 凭据或参考项目。

```sh
set -eu
package="$PWD"
work="$(mktemp -d)"
cd "$work"
unzip -q "$package"/lanvia-*-source.zip
unzip -q "$package"/lanvia-*-modules.zip
export GOMODCACHE="$work/module-cache" GOCACHE="$work/go-build"
export GOWORK=off GOVCS='*:off' GOTOOLCHAIN=local
export GOENV=off GOPROXY=off
proxy="$(python3 -c 'from pathlib import Path; print(Path("modules").resolve().as_uri())')"
cd lanvia
make GOPROXY="$proxy" deps
make GOPROXY=off build
python3 tests/independence.py
python3 tools/verify_image.py "$package"
```

比较逐文件内容应使用与交付相同的 SDK、编译器、标识和版本。不同工具链可能产生不同的字节、签名散列及声明。磁盘镜像包含卷和时间元数据，不承诺多次生成同一 SHA。`make deps` 省略 `GOPROXY` 参数会使用 Go 模块代理，若需离线请保留文件 URL。建议使用不含特殊字符的构建路径。不要设置关闭 TLS 或跳过依赖校验的选项。

## 测试和验收

```sh
make GOPROXY=off test
make GOPROXY=off components-test uninstall-test
make GOPROXY=off offline-routes-test
make GOPROXY=off offline-auth-test
make GOPROXY=off native-test
python3 tests/typography.py --captures
make design-test
make GOPROXY=off dmg
make GOPROXY=off release-check artifacts-test
```

- `artifacts-test` 需要已构建的镜像。它使用两个一次性测试标识，实际登记应用并写入测试偏好，验证正常退出、中途终止、并行测试互不影响，以及验证中断后镜像已推出。测试工具只对自己创建的路径调用系统登记工具。正式客户端和更新助手均不调用该工具。
- 原生与更新测试使用独立显示名称和随机标识，移除测试包内的 `lanvia://` 系统注册。退出时清理该次临时目录、登记和偏好。`.build/qa` 下的验收截图和编译缓存用于复查和增量编译。断电或 `SIGKILL` 会跳过进程退出清理。
- `test` 含更新校验、品牌和字色检查、Go vet、竞态测试、非特权代理恢复、文件和匿名 XPC 测试。需要本机回环及匿名 XPC 权限，不申请网络接管。外部网络受限时也需允许本机回环。`components-test` 和 `uninstall-test` 使用临时应用副本。
- 单独复测订阅可运行 `go test -mod=readonly -run 'TestSubscription|TestTrojan|TestFetchBoundaries' ./internal/catalog`。用模拟 DNS、本机 CONNECT 代理和临时 TLS 服务检查地址限制、请求内容、证书校验与重新导入。无需真实订阅或改动系统代理。
- `make GOPROXY=off update-checks` 使用临时公钥测试版本、签名、重定向和文件保护。`make GOPROXY=off update-test` 依赖已构建的应用，运行独立的 GUI 更新演练。请与原生测试错开。`make update-verifier` 编译与产品共用下载及验证代码的工具。
- 一般测试不要求数据库。要重放完整 SQL 验收，在执行 `make test` 前把 `LANVIA_TEST_PG_BIN` 指向本地 PostgreSQL 18 测试工具的绝对目录。使用独立临时实例、虚构凭据和 Unix 套接字，禁用数据库 TCP 监听。若未提供，该项明确显示跳过。测试不连接现有实例。本次从 [PostgreSQL 18.7 源码](https://www.postgresql.org/ftp/source/v18.7/) 构建，本地源码归档 SHA-256 为 `441dfae4280cae3e0425e5f876f80559fb0731c140f1aae22b3e5a54d0411bfd`。
- `offline-auth-test` 在临时应用内运行签名内核，以本机回环 HTTPS 网关和虚拟凭据分别验证手机令牌及已发验证码。检查取消、错误后原窗重试、菜单提示、日志脱敏、隧道和注销。窗口仅离屏渲染，测试不激活应用，不注册网络服务。
- `offline-routes-test` 需要已构建的应用和图形会话。在临时标识及独立 HOME 中驱动真实内核与 NSMenu，验证手选组、订阅 MATCH、局域网、未连接的公司范围、全局模式及服务提示。另在屏幕外的非激活面板用模拟订阅检查兼容明细、证书名单、确认启用、批量冲突预览、TCP 和 UDP 出口、例外移除和撤销。不开主窗口、不启用网络接管、不探测外网。`service-test` 另测动态配置快照、服务状态与匿名 XPC。
- `native-test` 用临时标识和 `LANVIA_QA` 编译原生入口，复制刚构建的实际内核。模拟钥匙串、接管失败及睡眠通知，不安装或启动特权服务。需登录的图形会话。前台焦点检查要求屏幕未锁定。`make GOPROXY=off measure-test` 另测约两分钟的进程资源及持续传包。两者不要同时运行。`python3 tools/captures.py` 从 `.build/qa` 提取白名单内的模拟截图到本地文档，需先完整运行两种测试并在能容纳 150% 的屏幕上核对截图。
- `make design-test` 通过真实无头 Chrome 操作原型和离线对照。`dmg` 生成应用与只读镜像。默认使用临时签名。发布时通过 `LANVIA_SIGN_IDENTITY` 和 `LANVIA_SIGN_KEYCHAIN` 指定项目证书与专用钥匙串，并校验叶证书指纹。`release-check` 校验实际二进制、独立性、本地文档链接、卷标志、挂载内容和签名。系统若提示 `hdiutil attach` 未来弃用，需按目标 SDK 验证迁移，当前测试环境命令仍可用。
- 大负载基准命令为 `go test -mod=readonly -run '^$' -bench=. -benchmem -benchtime=1s -count=3 -cpu=1 ./internal/policy ./internal/observe`。漏洞检查可使用 `govulncheck -db file:///path/to/verified-go-vulndb ./...`，将路径换成已核对的离线数据库。见 [Go 漏洞管理](https://go.dev/doc/security/vuln/)。

### Wi-Fi 登录与断网

`offline-routes-test` 模拟网络响应和主网卡变化，覆盖同一 Wi-Fi 上请求超时和登录重定向交替出现的情况。测试用真实子进程与回环端口检查暂停、保持断开、快速重启，以及恢复未确认时保留监听。`offline-auth-test` 还会在本地测试网关核对 VPN 注销次数。两项测试均不访问真实登录页。

在隔离测试 Mac 上分别开启 TUN、TUN 与系统代理，断网至少一分钟。确认 TUN 仍开启并显示「等待网络恢复」，回到原 Wi-Fi 或切换至新 Wi-Fi 后，检查同一虚拟接口自动恢复 TCP、UDP 和 DNS 转发。合盖再唤醒后重复验证。另在断网期间手动关闭 TUN，确认联网后不会重开。

连接需要认证的 Wi-Fi。TUN 开启时确认不会自动暂停，再选择「登录 Wi-Fi…」并确认暂停。仅开启系统代理时确认仍可自动暂停。暂停后核对原代理端口已关闭、系统代理回到接管前的设置、Wi-Fi 仍保持连接。在系统弹窗中完成认证，若未弹出则点「打开 Wi-Fi 登录页」。确认登录期间未自动重连，点击恢复后只启用按钮列出的方式，企业 VPN 仍需手动连接。再验证一次「保持断开」，并检查短暂切网不会触发相同的暂停。

## 本地标识和版本

应用使用 `brand.json` 的 `version` 和 `build`。网络服务使用 `networkVersion` 和 `networkBuild`，从 0.13.4 的构建 29 延续。服务代码、编译要求或协议变化时单独提升服务版本和构建号，核对内嵌版本与防降级检查使用同一构建号。仅应用变化时保留服务版本。证书签名构建可运行 `python3 tests/components.py 上一版本的服务文件路径`，验证相同服务代码重新签名后仍能通过检查。

`brand.json` 管理名称、前端包名、版本、API、文件名、Scheme 和默认 Bundle ID。`tools/brand.py` 校验 `design/package.json`、图标源散列和命名。可通过 `LANVIA_BUNDLE_ID` 指定包含独立 `lanvia` 段的开发标识，同时构建主程序与组件。新标识请在独立源码副本中构建，避免覆盖不同标识的产物。数据目录固定为 `~/Library/Application Support/Lanvia/`，不同开发标识不应共用同一实际用户资料目录。QA 有单独的临时主目录。

`tools/build.py` 按锁文件从本机缓存编译，内核与命令行使用 `-trimpath -buildvcs=false -mod=readonly`。在默认大小写不敏感的 APFS 上，`Contents/MacOS/Lanvia` 与 `Contents/Helpers/lanvia` 分开放置。嵌套组件分配 `.core`、`.cli`、`.proxy`、`.network` 和 `.update` 标识。服务端要求的内核签名哈希在编译网络辅助程序前取得，各组件哈希写入最终签名封装。切勿在封装后任意替换或重签内嵌组件。`make icons` 只在需要重新导出时使用随附 B 原版 SVG 进行等比例栅格化。常规构建使用已归档资产。

## 工具与本地交付

```sh
cli=dist/Lanvia.payload/Contents/Helpers/lanvia
"$cli" version
"$cli" check < profile.yaml
"$cli" check-rules < rules.yaml
printf '%s\n' '{"policy":{"mode":"rule"},"destination":{"host":"router.local","port":443}}' | "$cli" match
```

`check` 和 `check-rules` 从标准输入读取用户自行指定的文件，仅返回兼容性摘要。`match` 只使用输入中的本地策略，在未连接 VPN 的条件下预判。不会读取应用的钥匙串、活动配置或联网。示例中的本地文件需自行指定，不要把私有 URL 或密码放在命令参数里。

变更版本或依赖后，先在相同工具链运行 `python3 tools/notices.py` 刷新声明及 SBOM，核对变更、更新截图和报告，再执行构建与镜像验收。`python3 tools/deliver.py ../new-local-delivery` 只向不存在的项目外目录输出，含 DMG、源包、模块包、声明、文档和本地 `SHA256SUMS`。完整应用保存在 DMG 内。`tools/release_files.py` 只读挂载交付镜像，用其中的应用核对签名更新包，推出镜像后在独立目录组装 [GitHub 的 7 个附件](UPDATES.md#github-发布附件)。公开 `SHA256SUMS` 仅列其余 6 个文件。开发脚本不会推送代码或上传文件。
