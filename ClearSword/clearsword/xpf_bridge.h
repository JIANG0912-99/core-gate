#ifndef xpf_bridge_h
#define xpf_bridge_h

#include "common.h"

/*
 * 通过 dlopen 加载 lara 的两个预编译库：
 *   libxpf.dylib         — patchfinder（解析 kernelcache，按名字查符号）
 *   libgrabkernel2.dylib — 下载并提取 kernelcache
 *
 * 这样就不需要自己实现 ZIP64/deflate/IMG4/LZFSE，也不需要猜偏移。
 */

bool xpf_bridge_init(void);                /* dlopen + dlsym */
bool xpf_bridge_ensure_kernelcache(void);  /* 没有就下载到 Documents/kernelcache */
bool xpf_bridge_start(void);               /* xpf_start_with_kernel_path */
void xpf_bridge_dump_symbols(void);        /* xpf_print_all_items */
uint64_t xpf_bridge_resolve(const char *name);
void xpf_bridge_stop(void);

#endif /* xpf_bridge_h */
