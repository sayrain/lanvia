// Package build identifies the local binary and pipe protocol. Populated by tools/build.py.
package build

var Version = "dev"
var API = "1"

// BundleID is supplied only by the local app builder.
var BundleID = ""

// CertLeaf 为可选的固定代码签名证书 SHA-1 指纹（证书签名构建时由 tools/build.py 注入；ad hoc 构建为空）。
var CertLeaf = ""
