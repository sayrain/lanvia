export GOWORK := off
export GOVCS := *:off
export GOTOOLCHAIN := local
export GOTELEMETRY := off
export GOPROXY := https://proxy.golang.org
export PYTHONDONTWRITEBYTECODE := 1
export COPYFILE_DISABLE := 1
.PHONY: deps check test build dmg icons
deps:
	go mod download
	go mod verify
check:
	python3 tools/brand.py
	python3 tests/typography.py
	go vet -mod=readonly ./...
test: check guard-test service-test file-test update-checks
	go test -mod=readonly -race -count=1 ./...
build:
	python3 tools/build.py
dmg:
	python3 tools/build.py --dmg
icons:
	mkdir -p .build
	xcrun swiftc -parse-as-library -swift-version 5 tools/RenderIcon.swift -module-cache-path .build/clang -o .build/render-icon
	.build/render-icon
	iconutil -c icns assets/App/Lanvia.iconset -o assets/App/Lanvia.icns
	python3 tools/brand.py

.PHONY: guard-test components-test
guard-test:
	mkdir -p .build
	xcrun swiftc -parse-as-library -swift-version 5 -module-cache-path .build/clang helper/ProxyLease.swift tests/ProxyChecks.swift -o .build/proxy-test
	python3 tests/scratch.py .build/proxy-test
	xcrun swiftc -parse-as-library -D LANVIA_GUARD_MOCK -swift-version 5 -module-cache-path .build/clang helper/Proxy*.swift tests/ProxyMock.swift -o .build/guard-test
	python3 tests/guard.py
components-test:
	python3 tests/components.py

.PHONY: service-test
service-test:
	mkdir -p .build
	xcrun clang -std=c17 -Wall -Wextra -Werror tests/contract.c -o .build/contract
	.build/contract
	xcrun clang -std=c17 -mmacosx-version-min=15.0 -Wall -Wextra -Werror -fblocks tests/physical.c -framework CoreFoundation -o .build/physical-test
	.build/physical-test
	xcrun clang -std=c17 -mmacosx-version-min=15.0 -Wall -Wextra -Werror -fblocks tests/proxy_txn.c -framework CoreFoundation -o .build/proxy-txn-test
	.build/proxy-txn-test
	python3 -c 'import plistlib, pathlib; pathlib.Path(".build/upgrade-info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier":"local.lanvia.qa.upgrade","CFBundleVersion":"25","LanviaProtoRev":2}))'
	xcrun clang -std=c17 -mmacosx-version-min=15.0 -Wall -Wextra -Werror -Wl,-sectcreate,__TEXT,__info_plist,.build/upgrade-info.plist tests/upgrade_check.c -framework CoreFoundation -framework Security -o .build/upgrade-test
	codesign --force --sign - --timestamp=none --options runtime --identifier local.lanvia.qa.upgrade .build/upgrade-test
	python3 tests/scratch.py .build/upgrade-test "$$PWD/.build/upgrade-test" "identifier \"local.lanvia.qa.upgrade\" and cdhash H\"$$(codesign -dvvv .build/upgrade-test 2>&1 | sed -n 's/^CDHash=//p')\"" 'identifier "local.lanvia.qa.upgrade" and cdhash H"0000000000000000000000000000000000000000"'
	xcrun clang -std=gnu17 -mmacosx-version-min=15.0 -Wall -Wextra -Werror -fblocks -fsyntax-only internal/capture/peer_darwin.c
	xcrun clang -std=c17 -mmacosx-version-min=15.0 -Wall -Wextra -Werror -fblocks tests/xpc.c -o .build/xpc-test
	codesign --force --sign - --timestamp=none --options runtime --identifier local.lanvia.qa.xpc .build/xpc-test
	.build/xpc-test "$$(codesign -dvvv .build/xpc-test 2>&1 | sed -n 's/^CDHash=//p')"

.PHONY: file-test
file-test:
	mkdir -p .build
	xcrun swiftc -parse-as-library -D LANVIA_CERT_UNIT_TEST -swift-version 5 -module-cache-path .build/clang mac/PrivateFile.swift mac/WireGuardImport.swift mac/CertificateTrust.swift tests/FileChecks.swift -o .build/file-test
	python3 tests/scratch.py .build/file-test

.PHONY: uninstall-test native-test offline-routes-test design-test
uninstall-test:
	mkdir -p .build
	xcrun swiftc -typecheck -swift-version 5 -module-cache-path .build/clang tools/Uninstall.swift
	xcrun swiftc -D LANVIA_UNINSTALL_QA -swift-version 5 -module-cache-path .build/clang tools/Uninstall.swift -o .build/uninstall-check
	python3 tests/uninstall.py
native-test:
	sh tests/native.sh
offline-routes-test:
	sh tests/native.sh --offline-routes
.PHONY: offline-auth-test
offline-auth-test:
	sh tests/native.sh --offline-auth
design-test:
	node tests/design.mjs

.PHONY: release-check measure-test artifacts-test
artifacts-test:
	python3 tests/artifacts.py
release-check:
	python3 tests/bundle.py
	python3 tests/independence.py
	python3 tests/documents.py
	python3 tools/verify_image.py
measure-test:
	LANVIA_MEASURE=1 sh tests/native.sh

.PHONY: update-test update-checks update-verifier
update-test:
	python3 tests/update.py
update-checks:
	mkdir -p .build
	xcrun swiftc -parse-as-library -swift-version 5 -module-cache-path .build/clang mac/UpdateKit.swift tests/UpdateChecks.swift -o .build/update-checks
	python3 tests/scratch.py .build/update-checks
update-verifier:
	mkdir -p .build
	xcrun swiftc -parse-as-library -swift-version 5 -module-cache-path .build/clang mac/UpdateKit.swift mac/UpdateDownload.swift tests/VerifyUpdate.swift -o .build/verify-update
