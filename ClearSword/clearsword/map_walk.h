#ifndef map_walk_h
#define map_walk_h

#include "common.h"

/*
 * 遍历 vm_map 的 entry 链表，打印每个 region 的虚拟地址范围。
 * 这些是 VM 地址，不需要页表翻译即可读取，用来定位游戏模块的 __TEXT 段。
 */
void map_walk(uint64_t map);

#endif /* map_walk_h */
