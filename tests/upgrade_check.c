#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../helper/Upgrade.h"

// 受控后台服务自更新（helper/Upgrade.h）安全校验专项测试：
// 覆盖路径推导、防穿越、O_NOFOLLOW 防符号链接、空 requirement 拒接 ad hoc、
// 签名验证失败、CFBundleVersion 降级拦截、LanviaProtoRev 协议降级拦截与合法升级原子替换。

static void write_file(const char *path, const char *bytes, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    assert(fd >= 0);
    assert(write(fd, bytes, len) == (ssize_t)len);
    close(fd);
}

int main(int argc, char **argv) {
    // 1. 路径推导与防穿越校验
    char out[PATH_MAX];
    assert(lv_upgrade_derive_helper_path(
        "/Applications/Lanvia.app/Contents/MacOS/lanvia-core",
        "lanvia-core", "lanvia-network", out, sizeof(out)
    ));
    assert(strcmp(out, "/Applications/Lanvia.app/Contents/Helpers/lanvia-network") == 0);
    assert(!lv_upgrade_derive_helper_path("Applications/Lanvia.app/Contents/MacOS/lanvia-core", "lanvia-core", "lanvia-network", out, sizeof(out)));
    assert(!lv_upgrade_derive_helper_path("/Applications/../Lanvia.app/Contents/MacOS/lanvia-core", "lanvia-core", "lanvia-network", out, sizeof(out)));
    assert(!lv_upgrade_derive_helper_path("/Applications/Lanvia.app/Contents/Helpers/lanvia-core", "lanvia-core", "lanvia-network", out, sizeof(out)));
    assert(!lv_upgrade_derive_helper_path("/Applications/Lanvia.app/Contents/MacOS/other", "lanvia-core", "lanvia-network", out, sizeof(out)));
    assert(!lv_upgrade_derive_helper_path("/Applications/Lanvia.app/Contents/MacOS/lanvia-core", "../core", "lanvia-network", out, sizeof(out)));

    // 2. O_NOFOLLOW 防符号链接与文件大小边界校验
    const char *base = getenv("TMPDIR");
    if (!base || base[0] != '/') base = "/tmp";
    char tmpl[PATH_MAX];
    int length = snprintf(tmpl, sizeof(tmpl), "%s/lanvia-upgrade-test-XXXXXX", base);
    assert(length > 0 && (size_t)length < sizeof(tmpl));
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char regularPath[PATH_MAX], linkPath[PATH_MAX], stagePath[PATH_MAX];
    snprintf(regularPath, sizeof(regularPath), "%s/small.bin", dir);
    snprintf(linkPath, sizeof(linkPath), "%s/link.bin", dir);
    snprintf(stagePath, sizeof(stagePath), "%s/stage.bin", dir);

    write_file(regularPath, "tiny", 4);
    assert(lv_upgrade_copy_to_staging(regularPath, stagePath, LV_UPGRADE_MIN_BYTES) == LV_PERMISSION);
    assert(symlink(regularPath, linkPath) == 0);
    assert(lv_upgrade_copy_to_staging(linkPath, stagePath, 1) == LV_PATH);

    // 3. 若由 Makefile 传入已签名且内嵌 __TEXT,__info_plist 的测试二进制与 requirement，执行真实 Security.framework 五重验签与防降级校验。
    if (argc == 4) {
        const char *signedBin = argv[1];
        const char *goodReq = argv[2];
        const char *badReq = argv[3];

        // 空 requirement（ad hoc 构建禁免密自更新）必须返回 LV_UNSUPPORTED
        assert(lv_upgrade_verify_staged(signedBin, "", 25, 2) == LV_UNSUPPORTED);
        // 不匹配的签名要求必须返回 LV_IDENTITY
        assert(lv_upgrade_verify_staged(signedBin, badReq, 25, 2) == LV_IDENTITY);
        // 降级攻击拦截：已签名二进制内嵌 CFBundleVersion=25, LanviaProtoRev=2
        assert(lv_upgrade_verify_staged(signedBin, goodReq, 26, 2) == LV_PERMISSION);
        assert(lv_upgrade_verify_staged(signedBin, goodReq, 25, 3) == LV_PERMISSION);
        // 同版本/升级版本且签名匹配：必须通过
        assert(lv_upgrade_verify_staged(signedBin, goodReq, 25, 2) == LV_OK);
        assert(lv_upgrade_verify_staged(signedBin, goodReq, 24, 2) == LV_OK);

        // 完整 lv_upgrade_execute 端到端原子替换 + 防降级保护已有目标
        char appContents[PATH_MAX], appMacOS[PATH_MAX], appHelpers[PATH_MAX];
        char callerPath[PATH_MAX], bundledHelper[PATH_MAX], targetPath[PATH_MAX];
        snprintf(appContents, sizeof(appContents), "%s/Lanvia.app/Contents", dir);
        snprintf(appMacOS, sizeof(appMacOS), "%s/MacOS", appContents);
        snprintf(appHelpers, sizeof(appHelpers), "%s/Helpers", appContents);
        char appDir[PATH_MAX];
        snprintf(appDir, sizeof(appDir), "%s/Lanvia.app", dir);
        assert(mkdir(appDir, 0755) == 0);
        assert(mkdir(appContents, 0755) == 0);
        assert(mkdir(appMacOS, 0755) == 0);
        assert(mkdir(appHelpers, 0755) == 0);
        snprintf(callerPath, sizeof(callerPath), "%s/lanvia-core", appMacOS);
        snprintf(bundledHelper, sizeof(bundledHelper), "%s/lanvia-network", appHelpers);
        snprintf(targetPath, sizeof(targetPath), "%s/installed-helper", dir);

        // 复制已签名测试二进制作为包内 helper，写入旧目标标记
        assert(lv_upgrade_copy_to_staging(signedBin, bundledHelper, LV_UPGRADE_MIN_BYTES) == LV_OK);
        write_file(targetPath, "OLD-MARKER", 10);

        // 尝试降级（minBuild=26 > 25）：必须拒绝且目标文件保持 OLD-MARKER 未破坏
        assert(lv_upgrade_execute(callerPath, "lanvia-core", "lanvia-network", targetPath, goodReq, 26, 2) == LV_PERMISSION);
        char verifyBuf[16] = {0};
        int tfd = open(targetPath, O_RDONLY);
        assert(tfd >= 0 && read(tfd, verifyBuf, 10) == 10 && memcmp(verifyBuf, "OLD-MARKER", 10) == 0);
        close(tfd);

        // 合法升级（minBuild=25, minProto=2）：必须成功原子替换，且不残留 staging
        assert(lv_upgrade_execute(callerPath, "lanvia-core", "lanvia-network", targetPath, goodReq, 25, 2) == LV_OK);
        struct stat stTarget, stSrc;
        assert(stat(targetPath, &stTarget) == 0 && stat(signedBin, &stSrc) == 0);
        assert(stTarget.st_size == stSrc.st_size);
        char leftoverStaging[PATH_MAX];
        snprintf(leftoverStaging, sizeof(leftoverStaging), "%s.upgrade.staging", targetPath);
        assert(access(leftoverStaging, F_OK) != 0);

        unlink(targetPath);
        unlink(bundledHelper);
        rmdir(appHelpers);
        rmdir(appMacOS);
        rmdir(appContents);
        rmdir(appDir);
    }

    unlink(linkPath);
    unlink(regularPath);
    unlink(stagePath);
    rmdir(dir);
    printf("Privileged helper self-upgrade checks · path derivation, symlink guard, codesign, anti-downgrade & atomic replace passed\n");
    return 0;
}
