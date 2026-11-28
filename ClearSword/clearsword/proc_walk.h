#ifndef proc_walk_h
#define proc_walk_h

#include "common.h"

/*
 * 进程层：全部走 socket KRW 的指针追踪，不碰物理地址 / SPTM。
 * 所有函数失败都返回 0 或 false，绝不死循环。
 */

/* 从 socket 的 so_background_thread 反推本进程 proc（沿用原思路） */
uint64_t proc_find_self(void);

/* proc → task（经 p_ro->task） */
uint64_t proc_task(uint64_t proc);

/* 运行时探测 p_ro 偏移，成功返回 true 并输出 task */
bool proc_probe_task_layout(uint64_t self_proc, uint64_t* out_task);

/* 运行时探测 p_pid / p_list 的字段偏移，成功返回 true 并填入 g_offsets */
bool proc_probe_layout(uint64_t self_proc, int self_pid);

/* 按 pid 遍历 allproc 链表找 proc，找不到返回 0 */
uint64_t proc_find_by_pid(int target_pid);

/* 从 sysctl 枚举进程表，返回目标进程 pid（找不到返回 0） */
int proc_pid_from_sysctl(const char *name_hint);

/* 一步到位：拿目标进程的 proc / task */
uint64_t proc_task_for_pid(int target_pid);

/* 打印 proc 关键字段（调试用，只读） */
void proc_dump(uint64_t proc);

#endif /* proc_walk_h */
