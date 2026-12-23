#ifndef LANVIA_UPGRADE_H
#define LANVIA_UPGRADE_H

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "Contract.h"

// 受控后台服务自更新核心校验：
// 1. 不信任客户端传入路径，仅从 XPC 对端进程真实路径推导同包内 Helper 路径；
// 2. O_NOFOLLOW + S_ISREG + 体积上限打开源二进制并拷贝至仅 root 可写的私有 staging 文件（消除 TOCTOU）；
// 3. 使用 Security.framework 对 staging 文件执行严格代码签名校验（锚定固定证书叶指纹与标识符）；
// 4. 从受签名密封保护的嵌入式 __TEXT,__info_plist 核验 CFBundleVersion 与 LanviaProtoRev，严格防降级；
// 5. 全部通过后执行原子 rename 替换目标二进制。

enum {
    LV_UPGRADE_MIN_BYTES = 4096,
    LV_UPGRADE_MAX_BYTES = 32 * 1024 * 1024
};

static inline bool lv_upgrade_has_dot_segments(const char *path) {
    if (!path || path[0] != '/') return true;
    const char *p = path;
    while (*p) {
        if (*p == '/') {
            if (p[1] == '.' && (p[2] == '/' || p[2] == '\0')) return true;
            if (p[1] == '.' && p[2] == '.' && (p[3] == '/' || p[3] == '\0')) return true;
        }
        p++;
    }
    return false;
}

static inline bool lv_upgrade_valid_name(const char *name) {
    if (!name || !name[0] || strlen(name) > 96) return false;
    for (const char *p = name; *p; p++) {
        char c = *p;
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
    }
    return strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
}

static inline bool lv_upgrade_derive_helper_path(
    const char *callerPath, const char *coreName, const char *helperName,
    char *out, size_t outCap
) {
    if (!callerPath || !out || outCap == 0) return false;
    if (!lv_upgrade_valid_name(coreName) || !lv_upgrade_valid_name(helperName)) return false;
    if (lv_upgrade_has_dot_segments(callerPath)) return false;

    char suffix[160];
    int sn = snprintf(suffix, sizeof(suffix), "/Contents/MacOS/%s", coreName);
    if (sn <= 0 || (size_t)sn >= sizeof(suffix)) return false;

    size_t callerLen = strlen(callerPath);
    size_t suffixLen = (size_t)sn;
    if (callerLen <= suffixLen) return false;
    if (memcmp(callerPath + callerLen - suffixLen, suffix, suffixLen) != 0) return false;

    size_t appRootLen = callerLen - suffixLen;
    if (appRootLen == 0) return false;

    int written = snprintf(out, outCap, "%.*s/Contents/Helpers/%s", (int)appRootLen, callerPath, helperName);
    return written > 0 && (size_t)written < outCap && !lv_upgrade_has_dot_segments(out);
}

static inline bool lv_upgrade_parse_uint(CFTypeRef value, uint64_t *out) {
    if (!value || !out) return false;
    if (CFGetTypeID(value) == CFNumberGetTypeID()) {
        int64_t num = 0;
        if (!CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &num) || num < 0) return false;
        *out = (uint64_t)num;
        return true;
    }
    if (CFGetTypeID(value) == CFStringGetTypeID()) {
        char buf[64] = {0};
        if (!CFStringGetCString((CFStringRef)value, buf, sizeof(buf), kCFStringEncodingUTF8)) return false;
        if (buf[0] < '0' || buf[0] > '9') return false;
        char *end = NULL;
        errno = 0;
        unsigned long long parsed = strtoull(buf, &end, 10);
        if (errno != 0 || !end || *end != '\0') return false;
        *out = (uint64_t)parsed;
        return true;
    }
    return false;
}

static inline enum lv_status lv_upgrade_copy_to_staging(
    const char *srcPath, const char *stagingPath, size_t minBytes
) {
    if (!srcPath || !stagingPath || lv_upgrade_has_dot_segments(srcPath) || lv_upgrade_has_dot_segments(stagingPath)) {
        return LV_PERMISSION;
    }
    int srcFd = open(srcPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (srcFd < 0) return LV_PATH;

    struct stat st;
    if (fstat(srcFd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < (off_t)minBytes || st.st_size > (off_t)LV_UPGRADE_MAX_BYTES) {
        close(srcFd);
        return LV_PERMISSION;
    }

    (void)unlink(stagingPath);
    int dstFd = open(stagingPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0700);
    if (dstFd < 0) {
        close(srcFd);
        return LV_INTERFACE;
    }

    unsigned char buf[16384];
    off_t total = 0;
    enum lv_status status = LV_OK;
    for (;;) {
        ssize_t n = read(srcFd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            status = LV_PATH;
            break;
        }
        if (n == 0) break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(dstFd, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                status = LV_INTERFACE;
                break;
            }
            off += w;
        }
        if (status != LV_OK) break;
        total += n;
        if (total > (off_t)LV_UPGRADE_MAX_BYTES) {
            status = LV_PERMISSION;
            break;
        }
    }
    close(srcFd);

    if (status == LV_OK && total != st.st_size) {
        status = LV_PATH;
    }
    if (status == LV_OK && fsync(dstFd) != 0) {
        status = LV_INTERFACE;
    }
    if (status == LV_OK && geteuid() == 0 && fchown(dstFd, 0, 0) != 0) {
        status = LV_PERMISSION;
    }
    if (status == LV_OK && fchmod(dstFd, 0755) != 0) {
        status = LV_PERMISSION;
    }
    if (close(dstFd) != 0 && status == LV_OK) {
        status = LV_INTERFACE;
    }
    if (status != LV_OK) {
        (void)unlink(stagingPath);
    }
    return status;
}

static inline enum lv_status lv_upgrade_verify_staged(
    const char *stagingPath, const char *requirement, uint64_t minBuild, uint64_t minProto
) {
    // 仅允许固定证书签名构建启用免密自更新；无固定证书（如 ad hoc 构建）直接拒绝并回退管理员授权。
    if (!requirement || !requirement[0]) return LV_UNSUPPORTED;
    if (!stagingPath || lv_upgrade_has_dot_segments(stagingPath)) return LV_PERMISSION;

    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        NULL, (const UInt8 *)stagingPath, (CFIndex)strlen(stagingPath), false
    );
    if (!url) return LV_INTERFACE;

    SecStaticCodeRef code = NULL;
    OSStatus os = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
    CFRelease(url);
    if (os != errSecSuccess || !code) return LV_IDENTITY;

    CFStringRef reqStr = CFStringCreateWithCString(NULL, requirement, kCFStringEncodingUTF8);
    if (!reqStr) {
        CFRelease(code);
        return LV_INTERFACE;
    }
    SecRequirementRef req = NULL;
    os = SecRequirementCreateWithString(reqStr, kSecCSDefaultFlags, &req);
    CFRelease(reqStr);
    if (os != errSecSuccess || !req) {
        CFRelease(code);
        return LV_IDENTITY;
    }

    os = SecStaticCodeCheckValidity(code, kSecCSCheckAllArchitectures | kSecCSStrictValidate, req);
    CFRelease(req);
    if (os != errSecSuccess) {
        CFRelease(code);
        return LV_IDENTITY;
    }

    CFDictionaryRef info = NULL;
    os = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
    CFRelease(code);
    if (os != errSecSuccess || !info) return LV_IDENTITY;

    enum lv_status result = LV_PERMISSION;
    CFTypeRef plistObj = CFDictionaryGetValue(info, kSecCodeInfoPList);
    if (plistObj && CFGetTypeID(plistObj) == CFDictionaryGetTypeID()) {
        CFDictionaryRef plist = (CFDictionaryRef)plistObj;
        uint64_t newBuild = 0;
        uint64_t newProto = 0;
        bool hasBuild = lv_upgrade_parse_uint(CFDictionaryGetValue(plist, CFSTR("CFBundleVersion")), &newBuild);
        bool hasProto = lv_upgrade_parse_uint(CFDictionaryGetValue(plist, CFSTR("LanviaProtoRev")), &newProto);
        if (hasBuild && hasProto && newBuild >= minBuild && newProto >= minProto) {
            result = LV_OK;
        }
    }
    CFRelease(info);
    return result;
}

static inline enum lv_status lv_upgrade_execute(
    const char *callerPath, const char *coreName, const char *helperName,
    const char *targetPath, const char *requirement, uint64_t minBuild, uint64_t minProto
) {
    if (!requirement || !requirement[0]) return LV_UNSUPPORTED;
    if (!targetPath || lv_upgrade_has_dot_segments(targetPath)) return LV_PERMISSION;

    char srcPath[PATH_MAX];
    if (!lv_upgrade_derive_helper_path(callerPath, coreName, helperName, srcPath, sizeof(srcPath))) {
        return LV_PERMISSION;
    }

    char stagingPath[PATH_MAX];
    int sn = snprintf(stagingPath, sizeof(stagingPath), "%s.upgrade.staging", targetPath);
    if (sn <= 0 || (size_t)sn >= sizeof(stagingPath)) return LV_INTERFACE;

    enum lv_status st = lv_upgrade_copy_to_staging(srcPath, stagingPath, LV_UPGRADE_MIN_BYTES);
    if (st != LV_OK) return st;

    st = lv_upgrade_verify_staged(stagingPath, requirement, minBuild, minProto);
    if (st != LV_OK) {
        (void)unlink(stagingPath);
        return st;
    }

    if (rename(stagingPath, targetPath) != 0) {
        (void)unlink(stagingPath);
        return LV_INTERFACE;
    }
    return LV_OK;
}

#endif
