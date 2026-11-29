#include "smr.h"

#include <string.h>

#include "krw.h"

/*
 * SMR 指针解码（iOS 18 arm64e）。
 * 高位为 0 / 签名位之外时，需要把 SMR tag 位补回去；
 * 否则按 zone 指针处理（低 5 位是 tag）。
 */
uint64_t smr_kreadptr(uint64_t va) {
    uint64_t value = ds_xpaci(early_kread64(va));
    uint64_t bits = (DS_SMR_BASE << (62 - DS_T1SZ_BOOT));

    if ((value & bits) == 0) {
        return ((value & (0xFFFFFFFFFFFFC000ULL & ~bits)) | bits);
    }
    return (value & 0xFFFFFFFFFFFFFFE0ULL);
}

/*
 * kalloc 数组解码（仅非 PAC 设备需要）。
 * A16 支持 PAC，正常运行不会走到这里，保留以对齐公开实现。
 */
__attribute__((unused))
static uint64_t kallocarrdec(uint64_t ptr) {
    uint64_t shift = 64 - DS_T1SZ_BOOT - 1;
    uint64_t zone_mask = 1ULL << shift;
    if (ptr & zone_mask) {
        ptr &= ~0x1FULL;
    } else {
        ptr &= ~0x3FFFULL;
        ptr |= zone_mask;
    }
    return ptr;
}

uint64_t ipc_entry_lookup(uint64_t space, uint32_t name) {
    if (space == 0) {
        return 0;
    }
    uint64_t table = smr_kreadptr(space + DS_OFF_IPC_SPACE_TABLE);
    if (table == 0) {
        LOG_K("ipc_entry_lookup: table 为空 (space=0x%llx)", (unsigned long long)space);
        return 0;
    }
    /* A16(arm64e) 支持 PAC，不需要 kalloc 数组解码分支 */
    return table + (DS_SIZEOF_IPC_ENTRY * (uint64_t)(name >> 8));
}

uint64_t task_itk_space(uint64_t task) {
    if (!task) {
        return 0;
    }
    return smr_kreadptr(task + DS_OFF_TASK_ITK_SPACE);
}

uint64_t task_ipc_port_object(uint64_t task, uint32_t name) {
    uint64_t entry = ipc_entry_lookup(task_itk_space(task), name);
    if (!entry) {
        return 0;
    }
    return smr_kreadptr(entry + DS_OFF_IPC_ENTRY_OBJECT);
}

uint64_t task_ipc_port_kobject(uint64_t task, uint32_t name) {
    uint64_t obj = task_ipc_port_object(task, name);
    if (!obj) {
        return 0;
    }
    return smr_kreadptr(obj + DS_OFF_IPC_PORT_KOBJECT);
}
