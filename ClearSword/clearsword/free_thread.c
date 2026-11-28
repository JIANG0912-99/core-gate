#include "free_thread.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <time.h>

// 仅用于诊断：deadloop 超时后让线程退出，主线程存活
#define DS_FREE_THREAD_DEADLOOP_TIMEOUT_SEC 3

static int64_t ds_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void* free_thread_worker(void* arg) {
    free_thread_shared_t* shared = arg;

    while (atomic_load_explicit(&shared->free_thread_start, memory_order_seq_cst) == 0);

    mach_vm_address_t free_target = atomic_load_explicit(&shared->free_target_sync, memory_order_seq_cst);
    mach_vm_size_t free_target_size = atomic_load_explicit(&shared->free_target_size_sync, memory_order_seq_cst);

    while (atomic_load_explicit(&shared->go_sync, memory_order_seq_cst) == 0);

    while (atomic_load_explicit(&shared->go_sync, memory_order_seq_cst) != 0) {
        while (atomic_load_explicit(&shared->race_sync, memory_order_seq_cst) == 0);

        mach_port_t target_object = (mach_port_t)atomic_load_explicit(&shared->target_object_sync, memory_order_seq_cst);
        mach_vm_offset_t target_object_offset = atomic_load_explicit(&shared->target_object_offset_sync, memory_order_seq_cst);
        mach_vm_address_t target_addr = free_target;

        // 为打印而提取，等价于原来直接传字面量
        mach_vm_offset_t align = 0;
        int flags = VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE;

        if (free_target_size == 0) {
            printf("free_thread: selfcheck FAIL size==0\n");
        }
        if ((free_target_size & 0x3fff) != 0 || (align & 0x3fff) != 0) {
            printf("free_thread: align/size illegal size=0x%llx align=0x%llx\n",
                   (unsigned long long)free_target_size, (unsigned long long)align);
        }
        if ((target_addr & 0x3fff) != 0) {
            printf("free_thread: addr not 16K aligned addr=%p\n", (void*)target_addr);
        }

        kern_return_t kr = mach_vm_map(mach_task_self(), &target_addr, free_target_size, align, flags, target_object, target_object_offset, false, VM_PROT_DEFAULT,
                                       VM_PROT_DEFAULT, VM_INHERIT_NONE);

        printf("free_thread: kr=%d (%s) target=%p size=0x%llx align=0x%llx flags=0x%x obj_off=0x%llx\n",
               kr, mach_error_string(kr), (void*)target_addr, (unsigned long long)free_target_size,
               (unsigned long long)align, flags, (unsigned long long)target_object_offset);

        if (kr != KERN_SUCCESS) {
            int64_t start = ds_now_ms();
            while (1) {
                if (ds_now_ms() - start >= DS_FREE_THREAD_DEADLOOP_TIMEOUT_SEC * 1000) {
                    printf("[!] deadloop 3s: free_target not released, exit to keep main thread alive\n");
                    pthread_exit(NULL);
                }
                sched_yield();
            }
        }

        atomic_store_explicit(&shared->race_sync, 0, memory_order_seq_cst);
    }

    return NULL;
}
