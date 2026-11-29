#ifndef scan_ptov_h
#define scan_ptov_h

#include "common.h"

/*
 * 运行时扫描 ptov_table。
 * 静态 kernelcache 里 ptov_table 全为 0（arm_vm_init 运行时才填），
 * 所以只能在设备上用内核读扫已填充的数据段。
 *
 * 判据（ptov_entry_t = {phys, virt, size}）：
 *   phys ∈ [0x800000000, 0x900000000) 且 2MB 对齐
 *   virt 是内核指针 (>>40 == 0xffffff)
 *   size ∈ (0, 1GB]
 */
void scan_ptov(uint64_t addr, uint64_t size, const char *segname);

/* 按 kernel_base 推算各数据段并扫描 */
void scan_ptov_all(void);

#endif /* scan_ptov_h */
