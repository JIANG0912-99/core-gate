#ifndef phys_oob_h
#define phys_oob_h

#include "common.h"

/* 全部改为「失败即返回错误」，不再 while(1) 卡死 */
kern_return_t cs_init(mach_vm_size_t contiguous_mapping_size);
kern_return_t cs_read(mach_port_t mo, mach_vm_offset_t mo_offset,
                                   uint64_t size, uint64_t offset, uint8_t* buffer);
kern_return_t cs_read_retry(mach_port_t memory_object,
                                              mach_vm_offset_t seeking_offset,
                                              uint64_t oob_size, uint64_t oob_offset,
                                              uint8_t* read_buffer);
kern_return_t cs_write(mach_port_t mo, mach_vm_offset_t mo_offset,
                                    uint64_t size, uint64_t offset, uint8_t* buffer);

/*
 * BUILD 52：把 give_up / map_fail 两个「粘滞失败标志」清零。
 * 必须在每一轮物理 OOB 开始前调用（poc.c 的 pe_v1 轮循环里），
 * 否则 free 线程一次瞬时 map 失败就会永久短路后续所有读写。
 */
void cs_gate_reset(const char* who);

#endif /* phys_oob_h */
