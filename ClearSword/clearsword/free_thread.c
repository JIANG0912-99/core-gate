#include "free_thread.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <time.h>

/* 连续失败多少次就宣告放弃物理 OOB */
#define FREE_THREAD_FAIL_LIMIT 3
/* 单次等待 go_sync 的上限（毫秒），避免主线程放弃后本线程还在空转 */
/*
 * BUILD 44：3000 -> 60000。
 * 主线程在跑 pe_v1 之前要喷 0x5800 个 socket（几秒），这段时间 race_sync 一直是 0，
 * free 线程等 3 秒就自己退出了，后面的 OOB 全部白费（日志：race_sync 未归零）。
 * 正常结束靠 give_up 信号，不靠这个超时。
 */
#define FREE_THREAD_IDLE_LIMIT_MS 60000

static int64_t ds_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void* free_thread_worker(void* arg) {
    free_thread_shared_t* shared = arg;

    while (atomic_load_explicit(&shared->free_thread_start, memory_order_seq_cst) == 0) {
        if (atomic_load_explicit(&shared->give_up, memory_order_acquire)) {
            return NULL;
        }
        sched_yield();
    }

    mach_vm_address_t free_target = atomic_load_explicit(&shared->free_target_sync, memory_order_seq_cst);
    mach_vm_size_t free_target_size = atomic_load_explicit(&shared->free_target_size_sync, memory_order_seq_cst);

    while (atomic_load_explicit(&shared->go_sync, memory_order_seq_cst) == 0) {
        if (atomic_load_explicit(&shared->give_up, memory_order_acquire)) {
            return NULL;
        }
        sched_yield();
    }

    int consecutive_fails = 0;
    int64_t idle_since = ds_now_ms();

    while (atomic_load_explicit(&shared->go_sync, memory_order_seq_cst) != 0) {
        if (atomic_load_explicit(&shared->give_up, memory_order_acquire)) {
            LOG_K("free_thread: 收到放弃信号，退出");
            break;
        }

        /* 等待主线程发起一轮竞态；带超时，避免主线程崩了我们还在等 */
        bool raced = false;
        while (atomic_load_explicit(&shared->race_sync, memory_order_seq_cst) == 0) {
            if (atomic_load_explicit(&shared->give_up, memory_order_acquire)) {
                goto out;
            }
            if (ds_now_ms() - idle_since > FREE_THREAD_IDLE_LIMIT_MS) {
                /* 长时间没人来敲门，说明主流程已经结束 */
                goto out;
            }
            sched_yield();
        }
        raced = true;
        idle_since = ds_now_ms();
        (void)raced;

        mach_port_t target_object = (mach_port_t)atomic_load_explicit(&shared->target_object_sync, memory_order_seq_cst);
        mach_vm_offset_t target_object_offset = atomic_load_explicit(&shared->target_object_offset_sync, memory_order_seq_cst);
        mach_vm_address_t target_addr = free_target;

        kern_return_t kr = mach_vm_map(mach_task_self(), &target_addr, free_target_size, 0,
                                       VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, target_object,
                                       target_object_offset, false, VM_PROT_DEFAULT,
                                       VM_PROT_DEFAULT, VM_INHERIT_NONE);

        atomic_store_explicit(&shared->last_kr, (uint64_t)kr, memory_order_seq_cst);

        if (kr != KERN_SUCCESS) {
            consecutive_fails++;
            atomic_fetch_add_explicit(&shared->fail_count, 1, memory_order_seq_cst);
            LOG_K("free_thread: map 失败 kr=%d (%s) 连续=%d target=0x%llx off=0x%llx",
                  kr, mach_error_string(kr), consecutive_fails,
                  (unsigned long long)free_target,
                  (unsigned long long)target_object_offset);

            /* 把 race_sync 放开，让主线程不必等我们 */
            atomic_store_explicit(&shared->race_sync, 0, memory_order_seq_cst);

            if (consecutive_fails >= FREE_THREAD_FAIL_LIMIT) {
                LOG_K("free_thread: 连续 %d 次失败，宣告放弃物理 OOB", consecutive_fails);
                atomic_store_explicit(&shared->give_up, 1, memory_order_release);
                break;
            }
            continue;
        }

        consecutive_fails = 0;
        atomic_store_explicit(&shared->race_sync, 0, memory_order_seq_cst);
    }

out:
    /* 保证 race_sync 不会把主线程卡住 */
    atomic_store_explicit(&shared->race_sync, 0, memory_order_seq_cst);
    return NULL;
}
