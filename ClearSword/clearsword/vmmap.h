#ifndef vmmap_h
#define vmmap_h

#include "common.h"

/*
 * 移植自 lara/kexploit/TaskRop/vm.m（原版 by seo / rooootdev）
 *
 * 偏移取自 lara offsets.m：
 *   off_vm_map_hdr              = 0x10
 *   off_vm_map_header_links_next  = 0    (vm_map_header.links.next)
 *   off_vm_map_header_nentries    = 0
 *   off_vm_map_entry_links_next   = 0    (vm_map_entry.links.next)
 *   vm_map_entry.links.start    = 0x10   （vm.m 里硬编码）
 *   vm_map_entry.links.end      = 0x18
 */

uint64_t vm_map_get_header(uint64_t vm_map);
uint64_t vm_map_first_entry(uint64_t header);
uint64_t vm_map_next_entry(uint64_t entry);
uint32_t vm_map_nentries(uint64_t header);
void     vm_entry_get_range(uint64_t entry, uint64_t *start, uint64_t *end);

/* 在 vm_map 里找覆盖 address 的 entry，找不到返回 0 */
uint64_t vm_map_find_entry(uint64_t vm_map, uint64_t address);

/* 打印前 max_entries 个 entry（诊断用），返回实际打印数 */
int vm_map_dump(uint64_t vm_map, int max_entries);

#endif /* vmmap_h */
