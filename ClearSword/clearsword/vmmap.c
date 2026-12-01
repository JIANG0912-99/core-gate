#include "vmmap.h"

#include <mach/mach.h>
#include <string.h>

#include "krw.h"
#include "smr.h"

/*
 * mach_make_memory_entry_64 在 <mach/mach_vm.h> 里；这里显式声明，避免额外头文件依赖。
 * 参数顺序与 vm.m 的调用完全一致。
 */
extern kern_return_t mach_make_memory_entry_64(vm_map_t target_task,
                                               memory_object_size_t *size,
                                               memory_object_offset_t offset,
                                               vm_prot_t permission,
                                               mem_entry_name_port_t *object_handle,
                                               mem_entry_name_port_t parent_entry);

/* ============================================================
 * 内核读计数：守住"单次运行别上千次"的底线
 * ============================================================ */
static int g_vm_reads = 0;

/* vme_offset 的单位：4KB(12) 还是 16KB(14)，由 vm_calibrate_shift() 在真机自证 */
static int g_vme_shift = 12;

int vm_vme_shift(void) {
    return g_vme_shift;
}

int vm_kread_count(void) {
    return g_vm_reads;
}

void vm_kread_reset(void) {
    g_vm_reads = 0;
}

static bool vm_kread20(uint64_t addr, void *buf) {
    g_vm_reads++;
    return early_kread_checked(addr, buf, EARLY_KRW_LENGTH);
}

/* ============================================================
 * 基础校验
 * ============================================================ */

bool vm_is_kernel_ptr(uint64_t v) {
    /*
     * 内核 pointer space 判据：高 24 位全 1（0xFFFFFF00_00000000..0xFFFFFFFF_FFFFFFFF）。
     * 不能用 lara 的指针压缩基址 0xFFFFFFDC00000000 当下界 —— iOS 18.5 上
     * task->map / itk_space 落在 0xffffff7f... 段，那样会被误判成非法。
     * 压缩范围的检查在 vm_pack_selfcheck / VM_PP_MAX 里单独做。
     */
    return (v >> 40) == 0xFFFFFFULL;
}

bool vm_is_user_range(uint64_t start, uint64_t end) {
    if (start >= end) {
        return false;
    }
    if (end > VM_USER_ADDR_MAX) {
        return false;
    }
    return true;
}

static inline bool vm_is_kptr_aligned(uint64_t v, uint64_t align) {
    return vm_is_kernel_ptr(v) && ((v & (align - 1)) == 0);
}

static uint64_t vm_round_page(uint64_t v) {
    uint64_t p = (uint64_t)vm_page_size;
    if (p == 0) {
        p = 0x4000;
    }
    return (v + p - 1) & ~(p - 1);
}

/* ============================================================
 * 指针压缩（vm.m: vmpackptr / vmunpackptr，base-relative 分支）
 *   vm_pack_selfcheck() 已经验证过基址：解开后必须落在 kptr 段且 64 字节对齐
 * ============================================================ */

uint64_t vm_pack_ptr(uint64_t obj) {
    if (obj < VM_PP_BASE) {
        return 0;
    }
    return (obj - VM_PP_BASE) >> VM_PP_SHIFT;
}

uint64_t vm_unpack_ptr(uint32_t packed) {
    if (packed == 0) {
        return 0;
    }
    return VM_PP_BASE + ((uint64_t)packed << VM_PP_SHIFT);
}

/* ============================================================
 * vm_map / vm_map_entry 只读访问
 *   所有解引用之前都必须过 vm_is_kernel_ptr / 对齐 / 区间 三道校验
 * ============================================================ */

typedef struct vm_hdr_info {
    uint64_t hdr;
    uint64_t first;
    uint32_t nentries;
} vm_hdr_info_t;

static bool vm_read_map_header(uint64_t map, vm_hdr_info_t *h) {
    if (!h) {
        return false;
    }
    if (!vm_is_kptr_aligned(map, 8)) {
        LOG_ERR("vm_map 不是合法内核指针: 0x%llx", (unsigned long long)map);
        return false;
    }
    uint64_t hdr = map + OFF_VM_MAP_HDR;
    uint8_t b[EARLY_KRW_LENGTH];
    memset(b, 0, sizeof(b));
    /* 一次 0x20 读同时拿到 hdr+0x08(links.next) 与 hdr+0x20(nentries) */
    if (!vm_kread20(hdr + OFF_VM_MAP_HDR_LINKS_NEXT, b)) {
        LOG_ERR("读 vm_map header 失败 (hdr=0x%llx)", (unsigned long long)hdr);
        return false;
    }
    uint64_t first = 0;
    uint64_t nraw = 0;
    memcpy(&first, b + 0x00, 8);
    memcpy(&nraw, b + 0x18, 8);

    h->hdr = hdr;
    h->first = ds_xpaci(first);
    h->nentries = (uint32_t)(nraw & 0xFFFFFFFFULL);
    return true;
}

/*
 * 一次 0x20 读同时取出 entry+0x08(next) / +0x10(start) / +0x18(end)，
 * 这样遍历每条 entry 只花 1 次内核读。
 */
static bool vm_read_entry(uint64_t entry, uint64_t *next, uint64_t *start, uint64_t *end) {
    if (!vm_is_kptr_aligned(entry, 8)) {
        return false;
    }
    uint8_t b[EARLY_KRW_LENGTH];
    memset(b, 0, sizeof(b));
    if (!vm_kread20(entry + OFF_VM_ENTRY_LINKS_NEXT, b)) {
        return false;
    }
    uint64_t n = 0;
    uint64_t s = 0;
    uint64_t e = 0;
    memcpy(&n, b + 0x00, 8);
    memcpy(&s, b + 0x08, 8);
    memcpy(&e, b + 0x10, 8);
    if (next) {
        *next = ds_xpaci(n);
    }
    if (start) {
        *start = s;
    }
    if (end) {
        *end = e;
    }
    return true;
}

/*
 * 统一遍历实现：
 *   max       最多走几条
 *   verbose   是否逐条打印
 *   want      非 0 时找到覆盖它的 entry 就提前返回
 *   out/found 可选输出
 * 返回走过的条数，< 0 表示连 header 都没读到。
 */
static int vm_walk(uint64_t map, vmentry_info_t *out, int max, bool verbose,
                   uint64_t want, vmentry_info_t *found) {
    vm_hdr_info_t h;
    memset(&h, 0, sizeof(h));
    if (!vm_read_map_header(map, &h)) {
        return -1;
    }

    if (verbose) {
        LOG_K("  map         = 0x%llx", (unsigned long long)map);
        LOG_K("  header      = 0x%llx", (unsigned long long)h.hdr);
        LOG_K("  links.next  = 0x%llx", (unsigned long long)h.first);
        LOG_K("  nentries    = %u", (unsigned)h.nentries);
    }

    if (!vm_is_kptr_aligned(h.first, 8)) {
        LOG_ERR("  first entry 非法 0x%llx（vm_map 偏移或 nentries 不对）",
                (unsigned long long)h.first);
        return -1;
    }
    if (h.nentries == 0) {
        LOG_ERR("  nentries = 0，vm_map_header.nentries 偏移可疑（应为 0x20）");
    } else if (h.nentries > VM_MAP_MAX_NENTRIES) {
        LOG_ERR("  nentries 异常 (%u)，按上限 %u 处理",
                (unsigned)h.nentries, (unsigned)VM_MAP_MAX_NENTRIES);
    }

    int limit = max;
    if (limit <= 0 || limit > VM_WALK_HARD_LIMIT) {
        limit = VM_WALK_MAX_DEFAULT;
    }

    uint64_t cur = h.first;
    int n = 0;
    for (int i = 0; i < limit; i++) {
        if (!KRW_ALIVE()) {
            LOG_ERR("  KRW 已失效，停止遍历");
            break;
        }
        if (cur == h.hdr) {
            /* 双向链表的哨兵：回到 header 本身就说明走完了 */
            if (verbose) {
                LOG_K("  [%02d] 回到 header 哨兵，遍历结束", i);
            }
            break;
        }

        uint64_t next = 0;
        uint64_t s = 0;
        uint64_t e = 0;
        if (!vm_read_entry(cur, &next, &s, &e)) {
            LOG_ERR("  [%02d] 读 entry 失败 cur=0x%llx，停止", i, (unsigned long long)cur);
            break;
        }
        if (!vm_is_user_range(s, e)) {
            LOG_ERR("  [%02d] entry 区间非法 0x%llx - 0x%llx (entry=0x%llx)，停止",
                    i, (unsigned long long)s, (unsigned long long)e,
                    (unsigned long long)cur);
            break;
        }

        if (verbose) {
            LOG_K("  [%02d] 0x%09llx - 0x%09llx  size=0x%-9llx entry=0x%llx",
                  i,
                  (unsigned long long)s, (unsigned long long)e,
                  (unsigned long long)(e - s),
                  (unsigned long long)cur);
        }
        if (out && n < limit) {
            out[n].entry = cur;
            out[n].next = next;
            out[n].start = s;
            out[n].end = e;
        }
        n++;

        if (found && want >= s && want < e) {
            found->entry = cur;
            found->next = next;
            found->start = s;
            found->end = e;
            return n;
        }

        if (next == 0 || next == h.hdr || next == cur) {
            break;
        }
        if (!vm_is_kptr_aligned(next, 8)) {
            if (verbose) {
                LOG_ERR("  [%02d] next 指针非法 0x%llx，停止", i, (unsigned long long)next);
            }
            break;
        }
        cur = next;
    }
    return n;
}

int vm_map_dump(uint64_t map, vmentry_info_t *out, int max_entries) {
    return vm_walk(map, out, max_entries, true, 0, NULL);
}

bool vm_map_find_entry(uint64_t map, uint64_t address, vmentry_info_t *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    vmentry_info_t f;
    memset(&f, 0, sizeof(f));
    int n = vm_walk(map, NULL, VM_WALK_HARD_LIMIT, false, address, &f);
    if (n <= 0 || f.entry == 0) {
        return false;
    }
    *out = f;
    return true;
}

/*
 * 反向找 entry：从 header.links.prev（最后一条）往表头走。
 * mach_vm_allocate(VM_FLAGS_ANYWHERE) 一般给高地址，新 entry 就在表尾附近，
 * 反向走通常 1~5 步就能命中，比从头扫几百条省得多。
 * 一次 0x20 读拿全 prev/next/start/end。
 */
bool vm_map_find_entry_back(uint64_t map, uint64_t address, int max_steps, vmentry_info_t *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    vm_hdr_info_t h;
    memset(&h, 0, sizeof(h));
    if (!vm_read_map_header(map, &h)) {
        return false;
    }

    uint64_t cur = 0;
    if (!early_kread64_checked(h.hdr + 0x00, &cur)) {   /* links.prev */
        return false;
    }
    cur = ds_xpaci(cur);

    if (max_steps <= 0 || max_steps > VM_WALK_HARD_LIMIT) {
        max_steps = 64;
    }

    for (int i = 0; i < max_steps; i++) {
        if (!KRW_ALIVE()) {
            break;
        }
        if (cur == h.hdr || !vm_is_kptr_aligned(cur, 8)) {
            break;
        }
        uint8_t b[EARLY_KRW_LENGTH];
        memset(b, 0, sizeof(b));
        if (!vm_kread20(cur, b)) {          /* prev(0x00) next(0x08) start(0x10) end(0x18) */
            break;
        }
        uint64_t prev = 0;
        uint64_t nxt = 0;
        uint64_t s = 0;
        uint64_t e = 0;
        memcpy(&prev, b + 0x00, 8);
        memcpy(&nxt, b + 0x08, 8);
        memcpy(&s, b + 0x10, 8);
        memcpy(&e, b + 0x18, 8);
        prev = ds_xpaci(prev);

        if (!vm_is_user_range(s, e)) {
            break;
        }
        if (address >= s && address < e) {
            out->entry = cur;
            out->next = ds_xpaci(nxt);
            out->start = s;
            out->end = e;
            LOG_K("  反向命中：第 %d 步 entry=0x%llx range=0x%llx-0x%llx",
                  i, (unsigned long long)cur, (unsigned long long)s, (unsigned long long)e);
            return true;
        }
        if (prev == 0 || prev == cur) {
            break;
        }
        cur = prev;
    }
    return false;
}

/* ============================================================
 * 压缩基址自检：只读 entry 里的 32 位值，不解引用 vm_object
 *   正确的 base 下，所有 vm_object 应该聚在同一个 kalloc 区，
 *   而且全部 64 字节对齐、落在 [VM_PP_BASE, VM_PP_MAX] 内。
 * ============================================================ */

bool vm_pack_selfcheck(const vmentry_info_t *entries, int n, vm_packcheck_t *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (!entries || n <= 0) {
        return false;
    }

    int sane = 0;
    int samples = 0;
    uint64_t mn = 0;
    uint64_t mx = 0;

    for (int i = 0; i < n && samples < 64; i++) {
        if (!vm_is_kptr_aligned(entries[i].entry, 8)) {
            continue;
        }
        uint8_t b[EARLY_KRW_LENGTH];
        memset(b, 0, sizeof(b));
        if (!vm_kread20(entries[i].entry + OFF_VM_ENTRY_TAIL, b)) {
            break;
        }
        uint32_t packed = 0;
        memcpy(&packed, b + 0x0C, 4);   /* 0x3C: vme_object_or_delta */
        if (packed == 0) {
            continue;                /* __PAGEZERO 之类没有 object 的 entry */
        }
        uint64_t obj = vm_unpack_ptr(packed);
        samples++;
        bool ok = vm_is_kptr_aligned(obj, 64) && obj <= VM_PP_MAX;
        if (ok) {
            sane++;
            if (mn == 0 || obj < mn) mn = obj;
            if (mx == 0 || obj > mx) mx = obj;
        }
    }

    out->samples = samples;
    out->sane = sane;
    out->min = mn;
    out->max = mx;
    /*
     * BUILD 43：阈值 80%% -> 60%%。
     * 真机实测 iOS 18.5 上 28 条样本里 21 条合法（75%%），被 80%% 卡住。
     * 少数条目（submap / delta 编码）本来就不是 base-relative 对象，
     * 不该因为它们把整个自检判死。
     */
    out->ok = (samples >= 3 && sane * 100 >= samples * 60 &&
               (mx - mn) <= 0x40000000ULL);
    return out->ok;
}

/* ============================================================
 * vm.m: vmgetptr
 * ============================================================ */

bool vm_getptr(uint64_t map, uint64_t address, vmobj_t *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    vmentry_info_t e;
    memset(&e, 0, sizeof(e));
    if (!vm_map_find_entry(map, address, &e)) {
        LOG_ERR("vmgetptr: 没有 entry 覆盖 0x%llx", (unsigned long long)address);
        return false;
    }

    LOG_K("=== vm_map findentry 验证 ===");
    LOG_K("  target     = 0x%llx", (unsigned long long)address);
    LOG_K("  entry      = 0x%llx", (unsigned long long)e.entry);
    LOG_K("  range      = 0x%llx - 0x%llx (size=0x%llx)",
          (unsigned long long)e.start, (unsigned long long)e.end,
          (unsigned long long)(e.end - e.start));

    uint8_t b[EARLY_KRW_LENGTH];
    memset(b, 0, sizeof(b));
    /* 0x38..0x58：ctx+packed(0x38) 与 alias+offset(0x40) */
    if (!vm_kread20(e.entry + OFF_VM_ENTRY_TAIL, b)) {
        LOG_ERR("vmgetptr: 读 entry 对象字段失败");
        return false;
    }
    uint64_t union_word = 0;
    uint64_t off_word = 0;
    memcpy(&union_word, b + ENTRY_TAIL_UNION, 8);
    memcpy(&off_word, b + ENTRY_TAIL_OFFSET, 8);

    uint32_t ctx = (uint32_t)(union_word & 0xFFFFFFFFULL);
    uint32_t packed = (uint32_t)(union_word >> 32);
    uint64_t raw_off = (off_word >> 12) & VM_PP_MASK52;
    uint64_t obj_off = raw_off << 12;
    uint64_t obj = vm_unpack_ptr(packed);

    out->vmAddress = address;
    out->entryAddr = e.entry;
    out->entryStart = e.start;
    out->entryEnd = e.end;
    out->ctxRaw = ctx;
    out->packedRaw = packed;
    out->address = obj;
    out->rawOffset = raw_off;
    out->objectOffset = obj_off;
    out->entryOffset = (address - e.start) + obj_off;
    out->objectSane = vm_is_kptr_aligned(obj, 64) && obj <= VM_PP_MAX;

    LOG_K("  ctx word   = 0x%08x (atomic=%u is_sub_map=%u)",
          ctx, ctx & 1u, (ctx >> 1) & 1u);
    LOG_K("  packed obj = 0x%08x", packed);
    LOG_K("  unpack obj = 0x%llx  %s",
          (unsigned long long)obj, out->objectSane ? "格式合法" : "格式非法");
    LOG_K("  vme_offset = raw 0x%llx -> 字节 0x%llx",
          (unsigned long long)raw_off, (unsigned long long)obj_off);
    LOG_K("  entryOffset= 0x%llx", (unsigned long long)out->entryOffset);

    if (!out->objectSane) {
        LOG_ERR("  → 压缩解包结果非法，禁止任何 dereference");
        return false;
    }
    if (ctx & 0x2u) {
        LOG_ERR("  → entry 是 sub_map（is_sub_map=1），不是普通 object entry");
        return false;
    }
    return true;
}

/* ============================================================
 * 只读校验 vm_object 头：size @0x18 / ref_count @0x28，一次 0x20 读全拿到
 * ============================================================ */

bool vm_object_probe(vmobj_t *o) {
    if (!o || !o->address) {
        return false;
    }
    if (!vm_is_kptr_aligned(o->address, 16)) {
        LOG_ERR("vm_object 地址未 16 字节对齐: 0x%llx", (unsigned long long)o->address);
        return false;
    }

    uint8_t b[EARLY_KRW_LENGTH];
    memset(b, 0, sizeof(b));
    if (!vm_kread20(o->address + OFF_VM_OBJECT_SIZE, b)) {
        LOG_ERR("读 vm_object 头失败（不做任何后续动作）");
        return false;
    }
    uint64_t size = 0;
    uint64_t refw = 0;
    memcpy(&size, b + 0x00, 8);        /* +0x18 */
    memcpy(&refw, b + 0x10, 8);        /* +0x28 */
    uint32_t refc = (uint32_t)(refw & 0xFFFFFFFFULL);

    o->objectSizeWord = size;
    o->refWord = refw;
    o->refCount = refc;

    /*
     * vo_un1 在 XNU 里是 union（vou_size / vou_shadow / vou_pager）：
     * 文件映射的 object 有可能读到的是 pager 指针而不是尺寸。
     * 下面分开判定，别因为 size 不成立就把整条路堵死
     * （回落路径只需要 ref_count，不需要 size）。
     */
    o->sizeUsable = (size != 0 && size <= VM_OBJECT_MAX_SIZE && (size & 0xFFFULL) == 0);
    bool size_is_ptr = vm_is_kernel_ptr(size);
    bool ref_ok = (refc > 0 && refc < 0x100000u);
    bool ok = ref_ok && (o->sizeUsable || size_is_ptr);

    LOG_K("=== vm_object 头校验（只读）===");
    LOG_K("  vm_object  = 0x%llx", (unsigned long long)o->address);
    LOG_K("  vo_un1     = 0x%llx (%llu)%s", (unsigned long long)size,
          (unsigned long long)size,
          o->sizeUsable ? "  当作 size" : (size_is_ptr ? "  像 shadow/pager 指针" : "  不像 size"));
    LOG_K("  ref_count  = %u", (unsigned)refc);
    o->objectVerified = ok;
    if (ok) {
        LOG_K("  → ref_count 合理，允许进入映射阶段（lara 路径%s）",
              o->sizeUsable ? "" : "会跳过：size 不可用");
    } else {
        LOG_ERR("  → 头数据不合理，停在只读阶段（不会 panic）");
    }
    return ok;
}

/* ref_count + 1：借用游戏 vm_object 却不加引用，退出时会提前 free */
static bool vm_object_ref_up(vmobj_t *o) {
    if (!o || !o->objectVerified) {
        return false;
    }
    uint64_t word = (o->refWord & 0xFFFFFFFF00000000ULL) |
                    (uint64_t)(o->refCount + 1u);
    if (!early_kwrite64(o->address + OFF_VM_OBJECT_REFCOUNT, word)) {
        LOG_ERR("ref_count +1 写入失败");
        return false;
    }
    o->refWord = word;
    o->refCount++;
    return true;
}

static void vm_object_ref_down(vmobj_t *o) {
    if (!o || !o->objectVerified || o->refCount == 0) {
        return;
    }
    uint64_t word = (o->refWord & 0xFFFFFFFF00000000ULL) |
                    (uint64_t)(o->refCount - 1u);
    if (early_kwrite64(o->address + OFF_VM_OBJECT_REFCOUNT, word)) {
        o->refWord = word;
        o->refCount--;
    }
}

/*
 * 把 vm_object 指针与偏移写进 entry：
 *   0x38 低 32 位是 ctx 位（atomic / is_sub_map / context），必须原样保留
 *   0x40 低 12 位是 alias，也必须保留；高 52 位是 vme_offset（单位：VME_OFFSET 的 <<12）
 * 用两次 8 字节 RMW 写，避免 kwrite_zone_element 整块覆盖 entry 尾部。
 */
static bool vm_entry_read_tail(uint64_t entry, uint64_t *union_word, uint64_t *off_word, uint8_t *raw32) {
    uint8_t b[EARLY_KRW_LENGTH];
    memset(b, 0, sizeof(b));
    if (!vm_kread20(entry + OFF_VM_ENTRY_TAIL, b)) {
        return false;
    }
    uint64_t u = 0;
    uint64_t o = 0;
    memcpy(&u, b + ENTRY_TAIL_UNION, 8);
    memcpy(&o, b + ENTRY_TAIL_OFFSET, 8);
    if (union_word) {
        *union_word = u;
    }
    if (off_word) {
        *off_word = o;
    }
    if (raw32) {
        memcpy(raw32, b, 32);
    }
    return true;
}

static bool vm_entry_write_tail(uint64_t entry, const uint8_t *raw32) {
    return kwrite_length(entry + OFF_VM_ENTRY_TAIL, (void *)raw32, 32);
}

/*
 * 只改 entry 尾部 0x38/0x40 两个 8 字节字段，整段读写固定在 0x30..0x50。
 * 旧写法在 0x38 处写 32 字节 -> 0x58，越界 8 字节，真机直接
 * "zone bound checks ... overflows object ... of size 80" panic。
 */
static bool vm_entry_write_object(uint64_t entry, uint32_t ctx, uint32_t packed,
                                  uint64_t alias, uint64_t obj_off, uint8_t shift) {
    uint8_t b[EARLY_KRW_LENGTH];
    uint64_t old_union = 0;
    uint64_t old_off = 0;
    if (!vm_entry_read_tail(entry, &old_union, &old_off, b)) {
        LOG_ERR("entry tail 读取失败");
        return false;
    }

    uint64_t raw = (obj_off >> shift) & VM_PP_MASK52;
    uint64_t new_union = ((uint64_t)packed << 32) | (uint64_t)ctx;
    uint64_t new_off = (alias & 0xFFFULL) | (raw << 12);

    memcpy(b + ENTRY_TAIL_UNION, &new_union, 8);
    memcpy(b + ENTRY_TAIL_OFFSET, &new_off, 8);

    if (!vm_entry_write_tail(entry, b)) {
        LOG_ERR("entry tail 写入失败");
        return false;
    }
    LOG_K("  entry tail: union 0x%016llx -> 0x%016llx  off 0x%016llx -> 0x%016llx",
          (unsigned long long)old_union, (unsigned long long)new_union,
          (unsigned long long)old_off, (unsigned long long)new_off);
    return true;
}

static void vm_entry_restore(uint64_t entry, uint64_t union_word, uint64_t off_word) {
    uint8_t b[EARLY_KRW_LENGTH];
    if (!vm_entry_read_tail(entry, NULL, NULL, b)) {
        return;
    }
    memcpy(b + ENTRY_TAIL_UNION, &union_word, 8);
    memcpy(b + ENTRY_TAIL_OFFSET, &off_word, 8);
    vm_entry_write_tail(entry, b);
}

/* ============================================================
 * ipc 链：task -> itk_space -> table -> ipc_entry -> ipc_port -> kobject
 *   每一跳都先校验指针格式再读，不用 smr.c 里那版「直接解引用」的封装。
 *   （self task 的 itk_space 是 SMR 压缩指针，smr_kreadptr 负责还原）
 * ============================================================ */

static bool vm_ipc_kobject_checked(uint64_t task, uint32_t name, uint64_t *out) {
    if (!out) {
        return false;
    }
    *out = 0;

    uint64_t space = task_itk_space(task);
    if (!vm_is_kernel_ptr(space)) {
        LOG_ERR("  ipc: itk_space 非法 0x%llx", (unsigned long long)space);
        return false;
    }
    uint64_t table = smr_kreadptr(space + DS_OFF_IPC_SPACE_TABLE);
    if (!vm_is_kernel_ptr(table)) {
        LOG_ERR("  ipc: table 非法 0x%llx", (unsigned long long)table);
        return false;
    }
    uint64_t entry = table + DS_SIZEOF_IPC_ENTRY * (uint64_t)(name >> 8);
    if (!vm_is_kernel_ptr(entry)) {
        LOG_ERR("  ipc: entry 非法 0x%llx", (unsigned long long)entry);
        return false;
    }
    uint64_t port = smr_kreadptr(entry + DS_OFF_IPC_ENTRY_OBJECT);
    if (!vm_is_kernel_ptr(port)) {
        LOG_ERR("  ipc: port 非法 0x%llx", (unsigned long long)port);
        return false;
    }
    uint64_t kobj = smr_kreadptr(port + DS_OFF_IPC_PORT_KOBJECT);
    if (!vm_is_kernel_ptr(kobj)) {
        LOG_ERR("  ipc: kobject 非法 0x%llx", (unsigned long long)kobj);
        return false;
    }
    *out = kobj;
    return true;
}

/* ============================================================
 * vm.m: vmcreateshmemwithobj（lara 原路径）
 * ============================================================ */

bool vm_create_shmem_with_obj(vmobj_t *o, vmshmem_t *out) {
    if (!o || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (!o->objectVerified || !o->sizeUsable) {
        LOG_ERR("vmcreate: object 未通过只读校验或 size 不可用，拒绝进入写路径");
        return false;
    }
    if (o->objectSizeWord == 0 || o->objectSizeWord > VM_OBJECT_MAX_SIZE) {
        LOG_ERR("vmcreate: object size 不在允许范围 (0x%llx)",
                (unsigned long long)o->objectSizeWord);
        return false;
    }
    if (o->entryOffset != 0) {
        /*
         * lara 把 entryOffset 直接当 mach_vm_map 的偏移用；只有目标正好落在
         * vm_object 起点（entryOffset == 0）时这个语义才成立。
         * 非 0 时交给回落路径（它按 objectOffset 改 entry，语义是确定的）。
         */
        LOG_ERR("vmcreate: entryOffset=0x%llx 非 0，lara 路径不适用，转回落路径",
                (unsigned long long)o->entryOffset);
        return false;
    }

    uint64_t roundedsize = vm_round_page(o->objectSizeWord);
    LOG_K("=== vmcreateshmemwithobj（lara 路径）===");
    LOG_K("  object size = 0x%llx -> 0x%llx",
          (unsigned long long)o->objectSizeWord, (unsigned long long)roundedsize);

    mach_vm_address_t local = 0;
    kern_return_t kr = mach_vm_allocate(mach_task_self(), &local, roundedsize, VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS) {
        LOG_ERR("  mach_vm_allocate 失败: %s (%d)", mach_error_string(kr), kr);
        return false;
    }
    out->localBuf = (uint64_t)local;
    LOG_K("  local buffer = 0x%llx", (unsigned long long)local);

    mach_port_t memobj = MACH_PORT_NULL;
    memory_object_size_t entrysize = (memory_object_size_t)roundedsize;
    kr = mach_make_memory_entry_64(mach_task_self(), &entrysize,
                                   (memory_object_offset_t)local,
                                   VM_PROT_READ | VM_PROT_WRITE,
                                   &memobj, MACH_PORT_NULL);
    if (kr != KERN_SUCCESS) {
        LOG_ERR("  mach_make_memory_entry_64 失败: %s (%d)", mach_error_string(kr), kr);
        return false;   /* local 故意不释放：留作兜底读取点 */
    }
    LOG_K("  memobj port  = 0x%x", (unsigned)memobj);

    uint64_t named = 0;
    uint64_t backing = 0;
    uint64_t ent = 0;
    bool ok = false;

    if (!vm_ipc_kobject_checked(g_ctx.self_task, (uint32_t)memobj, &named)) {
        LOG_ERR("  named_entry 取不到：ipc 链某一跳非法（偏移或 SMR 解码不对）");
        goto out_port;
    }
    LOG_K("  named_entry  = 0x%llx", (unsigned long long)named);

    if (!early_kread64_checked(named + OFF_VM_NAMED_ENTRY_BACKING_COPY, &backing)) {
        goto out_port;
    }
    LOG_K("  backing_copy = 0x%llx", (unsigned long long)backing);
    if (!vm_is_kernel_ptr(backing)) {
        LOG_ERR("  backing_copy 非法，停在只读阶段");
        goto out_port;
    }

    if (!early_kread64_checked(backing + OFF_VM_NAMED_ENTRY_SIZE, &ent)) {
        goto out_port;
    }
    LOG_K("  候选 entry   = 0x%llx", (unsigned long long)ent);
    if (!vm_is_kptr_aligned(ent, 8)) {
        LOG_ERR("  候选 entry 非法，停在只读阶段");
        goto out_port;
    }

    {
        uint64_t nxt = 0;
        uint64_t s = 0;
        uint64_t e = 0;
        if (!vm_read_entry(ent, &nxt, &s, &e)) {
            LOG_ERR("  读候选 entry 失败");
            goto out_port;
        }
        LOG_K("  entry range  = 0x%llx - 0x%llx", (unsigned long long)s, (unsigned long long)e);
        if (!(s <= (uint64_t)local && (uint64_t)local < e)) {
            LOG_ERR("  候选 entry 不覆盖本地缓冲，放弃写入（转回落路径）");
            goto out_port;
        }

        uint8_t b[EARLY_KRW_LENGTH];
        memset(b, 0, sizeof(b));
        if (!vm_kread20(ent + OFF_VM_ENTRY_TAIL, b)) {
            goto out_port;
        }
        uint64_t union_word = 0;
        uint64_t off_word = 0;
        memcpy(&union_word, b + ENTRY_TAIL_UNION, 8);
        memcpy(&off_word, b + ENTRY_TAIL_OFFSET, 8);
        uint32_t ctx = (uint32_t)(union_word & 0xFFFFFFFFULL);
        uint64_t alias = off_word & 0xFFFULL;

        if (ctx & 0x2u) {
            LOG_ERR("  候选 entry 是 sub_map，不能改");
            goto out_port;
        }

        uint64_t old_union = union_word;
        uint64_t old_off = off_word;

        if (!vm_entry_write_object(ent, ctx, o->packedRaw, alias, o->objectOffset, (uint8_t)g_vme_shift)) {
            goto out_port;
        }

        mach_vm_address_t mapped = 0;
        vm_prot_t prot = VM_PROT_ALL | VM_PROT_IS_MASK;
        kr = mach_vm_map(mach_task_self(), &mapped, (mach_vm_size_t)vm_page_size, 0,
                         VM_FLAGS_ANYWHERE, memobj,
                         (memory_object_offset_t)o->entryOffset,
                         FALSE, prot, prot, VM_INHERIT_NONE);
        if (kr != KERN_SUCCESS) {
            LOG_ERR("  mach_vm_map 失败: %s (%d)，回滚 entry", mach_error_string(kr), kr);
            vm_entry_restore(ent, old_union, old_off);
            goto out_port;
        }

        LOG_K("  mapped       = 0x%llx", (unsigned long long)mapped);
        out->port = (uint64_t)memobj;
        out->remoteAddress = o->vmAddress;
        out->localAddress = (uint64_t)mapped;
        out->used = (mapped != 0);
        out->lara_path = true;
        ok = out->used;
    }

out_port:
    if (!ok) {
        mach_port_deallocate(mach_task_self(), memobj);
        out->port = 0;
    }
    return ok;
}

/* ============================================================
 * 回落路径：劫持『我们自己』的一条 entry
 *   - 不依赖 named_entry 那条链（语义在 iOS 18 上没验证过）
 *   - 只需要一个已验证的 vm_object 指针
 *   - 分配的那一页绝不释放，避免把借来的游戏页还回去
 * ============================================================ */

/* ============================================================
 * BUILD 46：记录被我们改写过 tail 的 entry，收尾时写回原值。
 * 不还原的话，进程退出时内核拆除 vm_map 会带着这些「指向别人 vm_object」
 * 的 entry 一起释放，容易触发 UAF / pmap 崩溃（也就是杀掉 App 后重启）。
 * ============================================================ */
#define VM_HIJACK_MAX 64

static struct {
    uint64_t entry;
    uint64_t union_word;
    uint64_t off_word;
} g_hijacks[VM_HIJACK_MAX];
static int g_hijack_count = 0;

static void vm_record_hijack(uint64_t entry, uint64_t union_word, uint64_t off_word) {
    for (int i = 0; i < g_hijack_count; i++) {
        if (g_hijacks[i].entry == entry) {
            return;
        }
    }
    if (g_hijack_count < VM_HIJACK_MAX) {
        g_hijacks[g_hijack_count].entry = entry;
        g_hijacks[g_hijack_count].union_word = union_word;
        g_hijacks[g_hijack_count].off_word = off_word;
        g_hijack_count++;
    }
}

void vm_restore_hijacks(void) {
    if (g_hijack_count <= 0) {
        return;
    }
    LOG_K("=== 收尾：还原 %d 条被改写的 vm_map entry ===", g_hijack_count);
    for (int i = g_hijack_count - 1; i >= 0; i--) {
        vm_entry_restore(g_hijacks[i].entry, g_hijacks[i].union_word, g_hijacks[i].off_word);
    }
    g_hijack_count = 0;
    LOG_K("  还原完成");
}

static bool vm_hijack_self_window_ex(vmobj_t *o, uint64_t objoff, uint8_t shift,
                                     uint64_t size, vmshmem_t *out) {
    if (!o || !out || !o->objectVerified) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    uint64_t mapsize = vm_round_page(size);
    if (mapsize == 0 || mapsize > VM_WINDOW_MAX) {
        LOG_ERR("  窗口尺寸不合法: 0x%llx", (unsigned long long)mapsize);
        return false;
    }

    LOG_K("=== vm_hijack_self_window（回落路径）===");
    if (!vm_is_kernel_ptr(g_ctx.self_task)) {
        LOG_ERR("  self_task 无效");
        return false;
    }
    uint64_t self_map = ds_xpaci(early_kread64(g_ctx.self_task + g_ctx.offsets.task_map));
    LOG_K("  self_map    = 0x%llx", (unsigned long long)self_map);
    if (!vm_is_kptr_aligned(self_map, 8)) {
        LOG_ERR("  self_map 非法");
        return false;
    }

    mach_vm_address_t local = 0;
    kern_return_t kr = mach_vm_allocate(mach_task_self(), &local, (mach_vm_size_t)mapsize,
                                        VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS || local == 0) {
        LOG_ERR("  mach_vm_allocate 失败: %s (%d)", mach_error_string(kr), kr);
        return false;
    }
    LOG_K("  local window = 0x%llx (0x%llx)", (unsigned long long)local,
          (unsigned long long)mapsize);

    vmentry_info_t e;
    memset(&e, 0, sizeof(e));
    if (!vm_map_find_entry_back(self_map, (uint64_t)local, 64, &e)) {
        if (!vm_map_find_entry(self_map, (uint64_t)local, &e)) {
            LOG_ERR("  在自己的 vm_map 里找不到 0x%llx 的 entry", (unsigned long long)local);
            return false;
        }
    }
    LOG_K("  self entry   = 0x%llx range = 0x%llx - 0x%llx",
          (unsigned long long)e.entry,
          (unsigned long long)e.start, (unsigned long long)e.end);
    if (e.start != (uint64_t)local || (e.end - e.start) < mapsize) {
        LOG_ERR("  entry 与分配窗口不一致（entry 0x%llx-0x%llx，local 0x%llx size 0x%llx）",
                (unsigned long long)e.start, (unsigned long long)e.end,
                (unsigned long long)local, (unsigned long long)mapsize);
        return false;
    }

    uint8_t b[EARLY_KRW_LENGTH];
    memset(b, 0, sizeof(b));
    if (!vm_kread20(e.entry + OFF_VM_ENTRY_TAIL, b)) {
        return false;
    }
    uint64_t union_word = 0;
    uint64_t off_word = 0;
    memcpy(&union_word, b + ENTRY_TAIL_UNION, 8);
    memcpy(&off_word, b + ENTRY_TAIL_OFFSET, 8);
    uint32_t ctx = (uint32_t)(union_word & 0xFFFFFFFFULL);
    uint64_t alias = off_word & 0xFFFULL;

    if (ctx & 0x2u) {
        LOG_ERR("  自己的 entry 是 sub_map，放弃");
        return false;
    }

    vm_record_hijack(e.entry, union_word, off_word);

    if (!vm_entry_write_object(e.entry, ctx, o->packedRaw, alias, objoff, shift)) {
        return false;
    }

    out->port = 0;
    out->remoteAddress = o->vmAddress;
    out->localAddress = (uint64_t)local;
    out->localBuf = (uint64_t)local;
    out->mappedSize = mapsize;
    out->used = true;
    out->lara_path = false;
    LOG_K("  hijack 完成：objoff=0x%llx shift=%u 读点=0x%llx 长度=0x%llx（远端 0x%llx）",
          (unsigned long long)objoff, (unsigned)shift,
          (unsigned long long)local, (unsigned long long)mapsize,
          (unsigned long long)o->vmAddress);
    return true;
}

static bool vm_hijack_self_window(vmobj_t *o, uint64_t size, vmshmem_t *out) {
    return vm_hijack_self_window_ex(o, o ? o->objectOffset : 0, (uint8_t)g_vme_shift, size, out);
}

bool vm_hijack_self_page(vmobj_t *o, vmshmem_t *out) {
    return vm_hijack_self_window(o, (uint64_t)vm_page_size, out);
}

/* ============================================================
 * 一步到位
 * ============================================================ */

bool vm_map_remote_page(uint64_t map, uint64_t address, vmshmem_t *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    vmobj_t o;
    memset(&o, 0, sizeof(o));
    if (!vm_getptr(map, address, &o)) {
        return false;
    }
    if (!vm_object_probe(&o)) {
        return false;
    }
    /* 要读的那一页必须完整落在 object 里，否则 fault 会越界（app 层 SIGBUS） */
    if (o.sizeUsable && o.objectOffset + (uint64_t)vm_page_size > o.objectSizeWord) {
        LOG_ERR("目标页超出 vm_object 范围：objoff=0x%llx size=0x%llx",
                (unsigned long long)o.objectOffset,
                (unsigned long long)o.objectSizeWord);
        return false;
    }
    if (!vm_object_ref_up(&o)) {
        return false;
    }

    if (vm_create_shmem_with_obj(&o, out)) {
        return true;
    }

    LOG_K("  lara 路径未走通，尝试回落路径");
    if (vm_hijack_self_page(&o, out)) {
        return true;
    }

    vm_object_ref_down(&o);
    LOG_ERR("两条映射路径都失败（没有做任何越界读）");
    return false;
}

/* ============================================================
 * BUILD 29：多页窗口 + 任意长度读
 *   一次 hijack 拿 [address, address+size)，读 [local, local+size) 就是游戏内存。
 *   窗口不释放（借来的 vm_page 归还回去会打乱引用计数），按预算累计。
 * ============================================================ */

static uint64_t g_vm_mapped = 0;

uint64_t vm_mapped_bytes(void) {
    return g_vm_mapped;
}

/*
 * 窗口一律从「entry 起点」开始映射：
 *   entry 自身的 vme_offset 就是它的 objectOffset（主二进制 __TEXT 上是 0），
 *   这样永远不需要去猜非 0 偏移的单位（<<12 / <<14），也就不会读错页。
 *   代价：窗口大小 = (address - entryStart) + size，调用方要自己控制总量。
 */
bool vm_map_window(uint64_t map, uint64_t address, uint64_t size, vmshmem_t *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    uint64_t page = (uint64_t)vm_page_size;
    if (page == 0 || size == 0) {
        return false;
    }

    vmobj_t o;
    memset(&o, 0, sizeof(o));
    if (!vm_getptr(map, address, &o)) {
        return false;
    }
    if (!vm_object_probe(&o)) {
        return false;
    }
    if (o.objectOffset != 0) {
        LOG_ERR("vm_map_window: entry 自身对象偏移 0x%llx 非 0（单位未验证），本版不支持",
                (unsigned long long)o.objectOffset);
        return false;
    }

    uint64_t base = o.entryStart;
    if (address < base || address + size > o.entryEnd) {
        LOG_ERR("vm_map_window: [0x%llx,+0x%llx) 超出 entry 0x%llx-0x%llx",
                (unsigned long long)address, (unsigned long long)size,
                (unsigned long long)o.entryStart, (unsigned long long)o.entryEnd);
        return false;
    }

    uint64_t mapsize = vm_round_page((address - base) + size);
    if (mapsize == 0 || mapsize > VM_WINDOW_MAX) {
        LOG_ERR("vm_map_window: 窗口 0x%llx 超过上限 0x%llx",
                (unsigned long long)mapsize, (unsigned long long)VM_WINDOW_MAX);
        return false;
    }
    if (o.sizeUsable && (address - base) + size > o.objectSizeWord) {
        LOG_ERR("vm_map_window: 读取范围超出 object size 0x%llx",
                (unsigned long long)o.objectSizeWord);
        return false;
    }
    if (g_vm_mapped + mapsize > VM_READ_BUDGET) {
        LOG_ERR("vm_map_window: 到映射预算（已用 0x%llx / 上限 0x%llx）",
                (unsigned long long)g_vm_mapped, (unsigned long long)VM_READ_BUDGET);
        return false;
    }

    if (!vm_object_ref_up(&o)) {
        return false;
    }
    vmshmem_t w;
    memset(&w, 0, sizeof(w));
    if (!vm_hijack_self_window(&o, mapsize, &w)) {
        vm_object_ref_down(&o);
        return false;
    }
    g_vm_mapped += mapsize;

    *out = w;
    out->remoteAddress = address;
    out->localAddress = w.localAddress + (address - base);   /* 校准到 caller 要的地址 */
    out->mappedSize = size;
    LOG_K("  window: base=0x%llx size=0x%llx -> local=0x%llx (读点 0x%llx)",
          (unsigned long long)base, (unsigned long long)mapsize,
          (unsigned long long)w.localAddress, (unsigned long long)out->localAddress);
    return true;
}

/*
 * BUILD 35：任意偏移窗口。
 * 与 vm_map_window 的区别：窗口不必从 entry 起点开始，objoff = entry 自身偏移 + (address - entry 起点)，
 * 单位由 vm_calibrate_shift() 在真机自证（12 = 4KB，14 = 16KB）。
 */
bool vm_map_window_at(uint64_t map, uint64_t address, uint64_t size, vmshmem_t *out) {
    if (!out || size == 0) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    uint64_t mapsize = vm_round_page(size);
    if (mapsize == 0 || mapsize > VM_WINDOW_MAX) {
        LOG_ERR("vm_map_window_at: 窗口 0x%llx 超过上限 0x%llx",
                (unsigned long long)mapsize, (unsigned long long)VM_WINDOW_MAX);
        return false;
    }
    if (g_vm_mapped + mapsize > VM_READ_BUDGET) {
        LOG_ERR("vm_map_window_at: 到映射预算（已用 0x%llx / 上限 0x%llx）",
                (unsigned long long)g_vm_mapped, (unsigned long long)VM_READ_BUDGET);
        return false;
    }

    vmobj_t o;
    memset(&o, 0, sizeof(o));
    if (!vm_getptr(map, address, &o)) {
        return false;
    }
    if (!vm_object_probe(&o)) {
        return false;
    }

    /* entry 自身的偏移按校准后的单位换算（raw<<shift），不能固定 <<12 */
    uint64_t objoff = (o.rawOffset << g_vme_shift) + (address - o.entryStart);
    if (o.sizeUsable && objoff + mapsize > o.objectSizeWord) {
        LOG_ERR("vm_map_window_at: objoff 0x%llx + 0x%llx 超出 object size 0x%llx",
                (unsigned long long)objoff, (unsigned long long)mapsize,
                (unsigned long long)o.objectSizeWord);
        return false;
    }

    if (!vm_object_ref_up(&o)) {
        return false;
    }
    o.vmAddress = address;
    if (!vm_hijack_self_window_ex(&o, objoff, (uint8_t)g_vme_shift, mapsize, out)) {
        vm_object_ref_down(&o);
        return false;
    }
    g_vm_mapped += mapsize;
    out->remoteAddress = address;
    LOG_K("  window_at: 0x%llx (0x%llx) objoff=0x%llx shift=%d -> local=0x%llx",
          (unsigned long long)address, (unsigned long long)mapsize,
          (unsigned long long)objoff, g_vme_shift,
          (unsigned long long)out->localAddress);
    return true;
}

/*
 * 校准 vme_offset 的单位：
 *   anchor  = 某个 entry 的起点（一定能从 offset 0 读到）
 *   probe   = 相对 anchor 的偏移（默认 0x4000）
 * 先按 offset 0 读一段当基准，再用 shift=12/14 各映射一次 probe 处，谁的内容对上用谁。
 */
bool vm_calibrate_shift(uint64_t map, uint64_t anchor, uint64_t probe_off) {
    LOG_K("=== 校准 vme_offset 单位（anchor=0x%llx probe=+0x%llx）===",
          (unsigned long long)anchor, (unsigned long long)probe_off);

    vmshmem_t w0;
    memset(&w0, 0, sizeof(w0));
    if (!vm_map_window(map, anchor, probe_off + 0x20, &w0)) {
        LOG_ERR("  基准窗口映射失败");
        return false;
    }
    uint8_t known[0x20];
    memset(known, 0, sizeof(known));
    memcpy(known, (const void *)(w0.localAddress + probe_off), sizeof(known));
    LOG_K("  基准 @0x%llx: %02x %02x %02x %02x %02x %02x %02x %02x ...",
          (unsigned long long)(anchor + probe_off),
          known[0], known[1], known[2], known[3], known[4], known[5], known[6], known[7]);

    for (int s = 12; s <= 14; s += 2) {
        vmobj_t o;
        memset(&o, 0, sizeof(o));
        if (!vm_getptr(map, anchor, &o)) {
            return false;
        }
        if (!vm_object_probe(&o)) {
            return false;
        }
        uint64_t objoff = o.objectOffset + probe_off;
        if (o.sizeUsable && objoff + (uint64_t)vm_page_size > o.objectSizeWord) {
            continue;
        }
        if (!vm_object_ref_up(&o)) {
            continue;
        }
        o.vmAddress = anchor + probe_off;
        vmshmem_t w;
        memset(&w, 0, sizeof(w));
        if (!vm_hijack_self_window_ex(&o, objoff, (uint8_t)s, (uint64_t)vm_page_size, &w)) {
            vm_object_ref_down(&o);
            continue;
        }
        g_vm_mapped += (uint64_t)vm_page_size;

        uint8_t cand[0x20];
        memset(cand, 0, sizeof(cand));
        memcpy(cand, (const void *)w.localAddress, sizeof(cand));
        bool same = (memcmp(cand, known, sizeof(known)) == 0);
        LOG_K("  shift=%d -> %02x %02x %02x %02x ... %s",
              s, cand[0], cand[1], cand[2], cand[3],
              same ? "内容一致 ✅" : "内容不一致");
        if (same) {
            g_vme_shift = s;
            LOG_K("  → 采用 shift=%d（%s）", s, s == 12 ? "4KB 单位" : "16KB 单位");
            return true;
        }
    }
    LOG_ERR("  两个 shift 都对不上，保持默认 shift=%d", g_vme_shift);
    return false;
}

bool vm_read_remote_at(uint64_t map, uint64_t address, void *buf, uint64_t len) {
    if (!buf || len == 0) {
        return true;
    }
    uint64_t done = 0;
    while (done < len) {
        if (!KRW_ALIVE()) {
            return false;
        }
        vmentry_info_t e;
        memset(&e, 0, sizeof(e));
        if (!vm_map_find_entry(map, address + done, &e)) {
            LOG_ERR("vm_read_remote_at: 0x%llx 不在任何 entry 内",
                    (unsigned long long)(address + done));
            return false;
        }
        uint64_t chunk = e.end - (address + done);
        if (chunk > len - done) {
            chunk = len - done;
        }
        if (chunk > VM_SCAN_CHUNK) {
            chunk = VM_SCAN_CHUNK;
        }
        vmshmem_t w;
        memset(&w, 0, sizeof(w));
        if (!vm_map_window_at(map, address + done, chunk, &w)) {
            LOG_ERR("vm_read_remote_at: 窗口映射失败 @0x%llx",
                    (unsigned long long)(address + done));
            return false;
        }
        memcpy((uint8_t *)buf + done, (const void *)w.localAddress, (size_t)chunk);
        done += chunk;
    }
    return true;
}

bool vm_read_remote(uint64_t map, uint64_t address, void *buf, uint64_t len) {
    if (!buf || len == 0) {
        return true;
    }
    vmshmem_t w;
    memset(&w, 0, sizeof(w));
    if (!vm_map_window(map, address, len, &w)) {
        return false;
    }
    memcpy(buf, (const void *)w.localAddress, (size_t)len);
    return true;
}
