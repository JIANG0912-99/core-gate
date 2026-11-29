#import "xpf_bridge.h"

#import <Foundation/Foundation.h>
#import <dlfcn.h>

#include <stdio.h>
#include <string.h>

static void *g_h_xpf = NULL;
static void *g_h_grab = NULL;

static int (*fn_start)(const char *) = NULL;
static uint64_t (*fn_resolve)(const char *) = NULL;
static void (*fn_print)(void) = NULL;
static const char *(*fn_err)(void) = NULL;
static void (*fn_stop)(void) = NULL;
static bool (*fn_grab)(NSString *) = NULL;
static bool (*fn_download)(NSString *, bool, NSString *) = NULL;

/* A16 / iPhone15,4 / iOS 18.5 (22F76) 的 fullrestore IPSW
 * 这个 CDN 支持 HTTP Range（OTA 那个不支持，libgrabkernel2 默认走 OTA）。 */
static NSString *const kIPSWFullRestore =
    @"https://updates.cdn-apple.com/2025SpringFCS/fullrestores/082-46337/"
    @"1BCE5E2A-FB8B-4BEF-89F0-4DC7E367061E/iPhone15,4_18.5_22F76_Restore.ipsw";

static char g_kc_path[PATH_MAX];

static NSString *kc_documents_path(void) {
    /* 优先用打进 IPA 的那份（bundle 内），没有才回落到 Documents */
    NSString *bundled = [[NSBundle mainBundle] pathForResource:@"kernelcache" ofType:nil];
    if (bundled.length > 0) {
        return bundled;
    }
    NSArray<NSString *> *dirs =
        NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = dirs.firstObject;
    if (docs.length == 0) {
        return nil;
    }
    return [docs stringByAppendingPathComponent:@"kernelcache"];
}

bool xpf_bridge_init(void) {
    if (g_h_xpf) {
        return true;
    }

    g_h_xpf = dlopen("@executable_path/libxpf.dylib", RTLD_NOW);
    if (!g_h_xpf) {
        LOG_K("dlopen libxpf 失败: %s", dlerror() ? dlerror() : "?");
        return false;
    }
    g_h_grab = dlopen("@executable_path/libgrabkernel2.dylib", RTLD_NOW);
    if (!g_h_grab) {
        LOG_K("dlopen libgrabkernel2 失败: %s", dlerror() ? dlerror() : "?");
    }

    fn_start = (int (*)(const char *))dlsym(g_h_xpf, "xpf_start_with_kernel_path");
    fn_resolve = (uint64_t (*)(const char *))dlsym(g_h_xpf, "xpf_item_resolve");
    fn_print = (void (*)(void))dlsym(g_h_xpf, "xpf_print_all_items");
    fn_err = (const char *(*)(void))dlsym(g_h_xpf, "xpf_get_error");
    fn_stop = (void (*)(void))dlsym(g_h_xpf, "xpf_stop");
    if (g_h_grab) {
        fn_grab = (bool (*)(NSString *))dlsym(g_h_grab, "grab_kernelcache");
        fn_download = (bool (*)(NSString *, bool, NSString *))dlsym(g_h_grab, "download_kernelcache");
    }

    LOG_K("xpf_bridge: start=%p resolve=%p print=%p err=%p grab=%p download=%p",
          (void *)fn_start, (void *)fn_resolve, (void *)fn_print,
          (void *)fn_err, (void *)fn_grab, (void *)fn_download);

    if (!fn_start || !fn_resolve) {
        LOG_ERR("xpf_bridge: 关键符号缺失，无法使用");
        return false;
    }
    return true;
}

bool xpf_bridge_ensure_kernelcache(void) {
    NSString *path = kc_documents_path();
    if (!path) {
        LOG_ERR("xpf_bridge: 取 Documents 失败");
        return false;
    }
    snprintf(g_kc_path, sizeof(g_kc_path), "%s", path.fileSystemRepresentation);

    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:path]) {
        NSDictionary *attr = [fm attributesOfItemAtPath:path error:nil];
        unsigned long long sz = [attr fileSize];
        LOG_K("xpf_bridge: 已有 kernelcache (%llu 字节)", sz);
        if (sz > 1024 * 1024) {
            return true;
        }
        LOG_ERR("xpf_bridge: kernelcache 太小，重新下载");
        [fm removeItemAtPath:path error:nil];
    }

    if (!fn_grab && !fn_download) {
        LOG_ERR("xpf_bridge: 没有下载函数，无法获取 kernelcache");
        return false;
    }

    BOOL ok = NO;
    /* 优先用 fullrestore URL（支持 HTTP Range） */
    if (fn_download) {
        LOG_K("xpf_bridge: 用 fullrestore URL 下载（支持 Range，约 18MB）");
        ok = fn_download(kIPSWFullRestore, false, path);
        LOG_K("xpf_bridge: download_kernelcache 返回 %d", (int)ok);
    }
    if (!ok && fn_grab) {
        LOG_K("xpf_bridge: 回退到 grab_kernelcache（自动识别设备）");
        ok = fn_grab(path);
        LOG_K("xpf_bridge: grab_kernelcache 返回 %d", (int)ok);
    }
    if (!ok) {
        LOG_ERR("xpf_bridge: 两种下载方式都失败");
        return false;
    }

    NSDictionary *attr = [fm attributesOfItemAtPath:path error:nil];
    LOG_K("xpf_bridge: 下载完成，%llu 字节", [attr fileSize]);
    return true;
}

bool xpf_bridge_start(void) {
    if (!fn_start) {
        return false;
    }
    if (g_kc_path[0] == '\0') {
        NSString *path = kc_documents_path();
        if (!path) {
            return false;
        }
        snprintf(g_kc_path, sizeof(g_kc_path), "%s", path.fileSystemRepresentation);
    }
    LOG_K("xpf_bridge: 解析 %s", g_kc_path);
    int rc = fn_start(g_kc_path);
    if (rc != 0) {
        LOG_ERR("xpf_bridge: xpf_start 失败: %s", fn_err ? fn_err() : "?");
        return false;
    }
    LOG_K("xpf_bridge: 解析成功");
    return true;
}

void xpf_bridge_dump_symbols(void) {
    if (!fn_print) {
        LOG_ERR("xpf_bridge: 没有 print_all_items");
        return;
    }
    LOG_K("=== xpf 支持的符号列表 ===");
    fn_print();
    LOG_K("=== 符号列表结束 ===");
}

uint64_t xpf_bridge_resolve(const char *name) {
    if (!fn_resolve) {
        return 0;
    }
    uint64_t v = fn_resolve(name);
    LOG_K("xpf: %-42s = 0x%llx", name, (unsigned long long)v);
    return v;
}

void xpf_bridge_stop(void) {
    if (fn_stop) {
        fn_stop();
    }
}
