#ifndef smr_h
#define smr_h

#include "common.h"

/*
 * iOS 18 / arm64e 的 SMR（shared memory region）指针解码 + ipc_space 表查找。
 * 常量全部来自公开 offset 表（按 CPU 家族硬编码），不需要解析 kernelcache：
 *   A16+ : t1sz_boot = 0x11
 *   smr_base = 2
 *   sizeof_ipc_entry = 0x18
 *   off_ipc_space_is_table = 0x20   (iOS 18.x)
 *   off_task_itk_space = 0x318      (iOS 18.x)
 *   off_ipc_entry_ie_object = 0x0
 *   off_ipc_port_ip_kobject = 0x48  (iOS 18.x)
 */

#define DS_T1SZ_BOOT            0x11ULL
#define DS_SMR_BASE             2ULL
#define DS_SIZEOF_IPC_ENTRY     0x18ULL
#define DS_OFF_TASK_ITK_SPACE   0x318ULL
#define DS_OFF_IPC_SPACE_TABLE  0x20ULL
#define DS_OFF_IPC_ENTRY_OBJECT 0x0ULL
#define DS_OFF_IPC_PORT_KOBJECT 0x48ULL

/* 读一个可能带 SMR 标记的指针并解码 */
uint64_t smr_kreadptr(uint64_t va);

/* 在 ipc_space 里定位 port name 对应的 ipc_entry 地址 */
uint64_t ipc_entry_lookup(uint64_t space, uint32_t name);

/* 从 task 拿 itk_space */
uint64_t task_itk_space(uint64_t task);

/* 从 task + port name 拿 ipc_port 对象 */
uint64_t task_ipc_port_object(uint64_t task, uint32_t name);

/* 从 task + port name 拿 port 的 kobject（task 结构本体） */
uint64_t task_ipc_port_kobject(uint64_t task, uint32_t name);

#endif /* smr_h */
