#include "vmmap.h"

#include "krw.h"

/*
 * 移植自 lara/kexploit/TaskRop/vm.m
 *
 * 关键偏移（lara offsets.m，iOS 18 分支）：
 *   off_vm_map_hdr                = 0x10
 *   off_vm_map_header_links_next  = 0
 *   off_vm_map_header_nentries    = 0
 *   off_vm_map_entry_links_next   = 0
 * vm_map_entry 的 start/end 在 links 结构里是第 3、4 个字段：
 *   prev(0x00) tnext(0x08) start(0x10) end(0x18)
 * 所以 vm.m 里 vmentrygetrange 直接读 +0x10（与上面一致）。
 */

#define OFF_VM_MAP_HDR                  0x10ULL
#define OFF_VM_MAP_HEADER_LINKS_NEXT    0x00ULL
/* lara 的 off_vm_map_header_nentries 是 0（未赋值），实际 nentries 在 links 之后：
 *   struct vm_map_header { struct vm_map_links links; /* 0x00..0x1F */ int nentries; /* 0x20 */ }
 * 用 +0x20，并在读数不合理时回落到固定上限。 */
#define OFF_VM_MAP_HEADER_NENTRIES      0x20ULL
#define OFF_VM_MAP_ENTRY_LINKS_NEXT     0x00ULL
#define OFF_VM_MAP_ENTRY_START          0x10ULL
#define OFF_VM_MAP_ENTRY_END            0x18ULL

/* 防止 entry 链表成环/被破坏时死循环 */
#define VM_MAP_MAX_ENTRIES              200000

uint64_t vm_map_get_header(uint64_t vm_map) {
    return vm_map + OFF_VM_MAP_HDR;
}

uint64_t vm_map_first_entry(uint64_t header) {
    uint64_t v = early_kread64(header + OFF_VM_MAP_HEADER_LINKS_NEXT);
    return ds_xpaci(v);
}

uint64_t vm_map_next_entry(uint64_t entry) {
    uint64_t v = early_kread64(entry + OFF_VM_MAP_ENTRY_LINKS_NEXT);
    return ds_xpaci(v);
}

uint32_t vm_map_nentries(uint64_t header) {
    /* 没有 32 位读原语，读 64 位取低 32 位 */
    uint64_t v = early_kread64(header + OFF_VM_MAP_HEADER_NENTRIES);
    uint32_t n = (uint32_t)(v & 0xFFFFFFFFULL);
    /* 读数不合理时回落到固定上限（遍历会自己按指针为空/成环停下） */
    if (n == 0 || n > VM_MAP_MAX_ENTRIES) {
        n = VM_MAP_MAX_ENTRIES;
    }
    return n;
}

void vm_entry_get_range(uint64_t entry, uint64_t *start, uint64_t *end) {
    if (start) {
        *start = early_kread64(entry + OFF_VM_MAP_ENTRY_START);
    }
    if (end) {
        *end = early_kread64(entry + OFF_VM_MAP_ENTRY_END);
    }
}

uint64_t vm_map_find_entry(uint64_t vm_map, uint64_t address) {
    if (vm_map == 0) {
        return 0;
    }
    uint64_t header = vm_map_get_header(vm_map);
    uint64_t entry = vm_map_first_entry(header);
    uint32_t n = vm_map_nentries(header);
    if (n > VM_MAP_MAX_ENTRIES) {
        n = VM_MAP_MAX_ENTRIES;
    }

    uint32_t steps = 0;
    while (entry != 0 && steps < n) {
        if (!KRW_ALIVE()) {
            return 0;
        }
        uint64_t s = 0, e = 0;
        vm_entry_get_range(entry, &s, &e);
        if (address >= s && address < e) {
            return entry;
        }
        entry = vm_map_next_entry(entry);
        steps++;
    }
    return 0;
}

int vm_map_dump(uint64_t vm_map, int max_entries) {
    if (vm_map == 0) {
        LOG_ERR("vm_map_dump: vm_map 为空");
        return 0;
    }
    uint64_t header = vm_map_get_header(vm_map);
    uint64_t entry = vm_map_first_entry(header);
    uint32_t n = vm_map_nentries(header);

    LOG_K("vm_map = 0x%llx", (unsigned long long)vm_map);
    LOG_K("  header   = 0x%llx", (unsigned long long)header);
    LOG_K("  nentries = %u", n);
    LOG_K("  first    = 0x%llx", (unsigned long long)entry);

    if (entry == 0 || (entry >> 40) != 0xffffff) {
        LOG_ERR("  first entry 不像内核指针，vm_map 结构可能不对");
        return 0;
    }

    int cnt = 0;
    uint32_t steps = 0;
    uint32_t limit = (n > VM_MAP_MAX_ENTRIES) ? VM_MAP_MAX_ENTRIES : n;
    while (entry != 0 && cnt < max_entries && steps < limit) {
        if (!KRW_ALIVE()) {
            break;
        }
        uint64_t s = 0, e = 0;
        vm_entry_get_range(entry, &s, &e);
        LOG_K("  [%3d] 0x%012llx - 0x%012llx  size=0x%llx  entry=0x%llx",
              cnt,
              (unsigned long long)s, (unsigned long long)e,
              (unsigned long long)(e - s),
              (unsigned long long)entry);
        entry = vm_map_next_entry(entry);
        cnt++;
        steps++;
    }
    LOG_K("vm_map_dump: 打印 %d 个（nentries=%u）", cnt, n);
    return cnt;
}
