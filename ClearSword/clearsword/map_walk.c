#include "map_walk.h"

#include <string.h>

#include "krw.h"

/* XNU arm64 (iOS 18.x) 公开结构偏移 */
#define VM_MAP_HDR_OFF          0x10   /* vm_map.hdr */
#define VM_MAP_HDR_LINKS_NEXT   0x08   /* hdr.links.next */
#define VM_MAP_HDR_NENTRIES     0x20   /* hdr.nentries */
#define VM_ENTRY_LINKS_NEXT     0x08   /* entry.links.next */
#define VM_ENTRY_START          0x10   /* entry.links.start */
#define VM_ENTRY_END            0x18   /* entry.links.end */

#define MAP_WALK_MAX 200

static bool is_kptr(uint64_t v) {
    return v != 0 && (v >> 40) == 0xffffff;
}

void map_walk(uint64_t map) {
    if (!is_kptr(map)) {
        LOG_K("map_walk: bad vm_map 0x%llx", (unsigned long long)map);
        return;
    }

    uint64_t hdr = map + VM_MAP_HDR_OFF;
    uint64_t nentries_raw = early_kread64(hdr + VM_MAP_HDR_NENTRIES);
    /* nentries 是 int（低 32 位），高 32 位是 pad */
    uint32_t nentries = (uint32_t)(nentries_raw & 0xFFFFFFFFULL);

    if (nentries == 0 || nentries > 100000) {
        LOG_K("map_walk: suspicious nentries=0x%llx (raw)", (unsigned long long)nentries_raw);
        nentries = MAP_WALK_MAX;
    }

    LOG_K("map_walk: vm_map=0x%llx  nentries=%u", (unsigned long long)map, nentries);

    uint64_t entry = early_kread64(hdr + VM_MAP_HDR_LINKS_NEXT);
    if (!is_kptr(entry)) {
        LOG_K("map_walk: first entry invalid 0x%llx", (unsigned long long)entry);
        return;
    }

    uint32_t limit = (nentries < MAP_WALK_MAX) ? nentries : MAP_WALK_MAX;
    uint64_t biggest_start = 0;
    uint64_t biggest_size = 0;

    for (uint32_t i = 0; i < limit; i++) {
        uint64_t start = early_kread64(entry + VM_ENTRY_START);
        uint64_t end = early_kread64(entry + VM_ENTRY_END);
        uint64_t size = (end > start) ? (end - start) : 0;

        LOG_K("  [%03u] 0x%012llx - 0x%012llx  size=0x%llx",
              i, (unsigned long long)start, (unsigned long long)end,
              (unsigned long long)size);

        if (size > biggest_size) {
            biggest_size = size;
            biggest_start = start;
        }

        uint64_t next = early_kread64(entry + VM_ENTRY_LINKS_NEXT);
        if (!is_kptr(next) || next == entry) {
            LOG_K("  (链表结束于第 %u 项)", i);
            break;
        }
        entry = next;
    }

    if (biggest_size) {
        LOG_K("map_walk: 最大 region 起始 0x%llx 大小 0x%llx —— 很可能是游戏镜像 __TEXT",
              (unsigned long long)biggest_start, (unsigned long long)biggest_size);
    }
}
