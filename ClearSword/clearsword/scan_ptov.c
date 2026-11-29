#include "scan_ptov.h"

#include <string.h>

#include "krw.h"

/* 每段先扫这么多，控时间 */
#define SCAN_LIMIT 0x40000ULL   /* 256 KB */
#define PHYS_MIN   0x800000000ULL
#define PHYS_MAX   0x900000000ULL
#define SIZE_MAX   0x40000000ULL  /* 1 GB */

/* 各段相对 kernel_base 的偏移（来自静态段表，相对 __TEXT 起始 0xfffffff007004000） */
#define TEXT_BASE_STATIC 0xfffffff007004000ULL
#define DATA_CONST_OFF   (0xfffffff007a08000ULL - TEXT_BASE_STATIC)  /* 0x4d8000 附近 */
#define DATA_CONST_SIZE  0x4d8000ULL
#define DATA_OFF         (0xfffffff00a6b4000ULL - TEXT_BASE_STATIC)
#define DATA_SIZE        0x24c000ULL

static bool is_kptr(uint64_t v) {
    return v != 0 && (v >> 40) == 0xffffff;
}

void scan_ptov(uint64_t addr, uint64_t size, const char *segname) {
    uint64_t limit = (size < SCAN_LIMIT) ? size : SCAN_LIMIT;
    LOG_K("扫描 %s: 0x%llx - 0x%llx (limit 0x%llx)",
          segname, (unsigned long long)addr,
          (unsigned long long)(addr + limit), (unsigned long long)limit);

    int found = 0;
    uint64_t reads = 0;

    for (uint64_t off = 0; off + 24 <= limit; off += 8) {
        if (!KRW_ALIVE()) {
            LOG_K("  ! KRW 已失效，中止扫描");
            return;
        }
        /* 第一次读：phys。绝大多数位置在这里就被排除，只花 1 次读 */
        uint64_t phys = early_kread64(addr + off);
        reads++;
        if (phys < PHYS_MIN || phys >= PHYS_MAX) {
            continue;
        }
        if (phys & 0x1FFFFFULL) {   /* 2MB 对齐 */
            continue;
        }
        /* 第二次读：virt */
        uint64_t virt = ds_xpaci(early_kread64(addr + off + 8));
        reads++;
        if (!is_kptr(virt)) {
            continue;
        }
        /* 第三次读：size */
        uint64_t sz = early_kread64(addr + off + 16);
        reads++;
        if (sz == 0 || sz > SIZE_MAX) {
            continue;
        }

        LOG_K("  *** 候选 %s+0x%llx: phys=0x%llx virt=0x%llx size=0x%llx",
              segname, (unsigned long long)off,
              (unsigned long long)phys, (unsigned long long)virt,
              (unsigned long long)sz);
        LOG_K("      绝对地址 = 0x%llx", (unsigned long long)(addr + off));
        if (++found >= 8) {
            LOG_K("  (已达 8 个候选上限，停止本段)");
            break;
        }
    }
    LOG_K("  %s 扫描完成：命中 %d 个，共 %llu 次读", segname, found,
          (unsigned long long)reads);
}

void scan_ptov_all(void) {
    if (g_ctx.kernel_base == 0) {
        LOG_ERR("scan_ptov_all: kernel_base 为空");
        return;
    }
    LOG_K("=== 动态扫描 ptov_table（kernel_base=0x%llx）===",
          (unsigned long long)g_ctx.kernel_base);

    /* __DATA_CONST */
    scan_ptov(g_ctx.kernel_base + DATA_CONST_OFF, DATA_CONST_SIZE, "__DATA_CONST");
    /* __DATA */
    scan_ptov(g_ctx.kernel_base + DATA_OFF, DATA_SIZE, "__DATA");
}
