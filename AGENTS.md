# Lanvia 发布规则

- 离线依赖包 `lanvia-*-modules.zip` 仅保存在本地完整交付目录用于离线重建与验收，禁止上传到 GitHub、提交到仓库或打入公开源码包。
- GitHub Releases 仅上传 `tools/release_files.py` 生成的 7 个公开文件：安装镜像、应用更新 ZIP、签名清单、源码 ZIP、SBOM、第三方声明与 `SHA256SUMS`。公开校验清单仅列前 6 项，保留本地完整校验清单。
- 发布前核对公开附件目录与上述清单完全一致，Release 标题与正文仅使用版本号（不附加构建号）。
