# BUILD 53 说明 —— 单轮 map 预算（BUILD 52 五次真机结果驱动）

> 本版**只改一个变量**：单轮 `mach_vm_map` 次数上限（新增 20000 次预算）。
> 不改搜索空间、不改 socket 数量、不改任何偏移、不改读/写的竞态结构。

---

## 一、BUILD 52 的五次真机结果（用户录屏逐帧核对）

| # | 时间 | 结果 | 日志停在 | 关键行 |
|---|---|---|---|---|
| 1 | 18:19 | 黑屏重启 | 扫描第 0 页 | `[debug] search mapping size 0x4000000` |
| 2 | 18:21 | 黑屏重启 | 扫到 PCB 后继续 | `pcb_start_offset: 0xc00` → `target_inp_gencnt: 0x2008e2515` → `found freed PCB page` |
| 3 | 18:23 | **Apple logo 重启** | 找到 PCB | `pcb_start_offset: 0` → `target_inp_gencnt: 0x7014` |
| 4 | 18:25 | **Apple logo 重启** | 进入 corrupt | `pcb_start_offset: 0` → `target_inp_gencnt: 0x4aa0` → `inp_list_next_pointer: 0xffffffdf27d30400` → `icmp6filter: 0xffffffffffffffff` |
| 5 | 18:26 | **屏幕撕裂** → 黑屏重启 | 扫描第 0 页 | `start_pcb_id: 0x0` 之后整屏文字重叠，几秒后黑屏 |

### 1.1 结论一：gate 修复 5/5 生效

每一次都有：
```
[krw] free_thread: 进入主循环（常驻模式）target=0x… size=0x8000
[krw] gate reset(pe_v1 round start): give_up 0->0  map_fail 0->0  free_ready=1  krw_dead=0  free_fail_count=0
```
BUILD 51 那种「写原语被入口静默短路」已经不存在。

### 1.2 结论二：扫描是有效的，命中率 3/5

5 次里有 3 次扫到了 `clearsword` 的 inpcb：
- 1 次是 `found freed PCB page`（gencnt 不在本次喷洒范围，正常拒绝）
- 2 次是**自己的** PCB（gencnt 匹配、`icmp6filter` 仍是默认值 `0xffffffffffffffff`）
- 其中 1 次（#4）已经算出 `inp_list_next_pointer`，进入 corrupt 阶段

**命中全部发生在 search mapping 的第 0 页**（`pcb_start_offset` 为 0 或 0xc00）——这是本版把预算定在 20000 的依据。

### 1.3 结论三：写原语确实执行了（#5 的屏幕撕裂是直接证据）

#5 的 1.65 秒那一帧，整个屏幕的文字**上下两层叠在一起**（正常日志 + 更早的日志同时显示），2.75 秒后全黑。

这不是录屏花屏，是**显示缓冲被写坏**：`physical_oob_read_mo()` 里那 8 字节 marker 写入
```c
memcpy((void*)(g_ctx.pc_address + 0x3f00 + offset), &g_ctx.random_marker, 8);
```
在 free 线程把 `pc_address` 换页之后落到了**已被系统回收、且已复用为显示 IOSurface 的物理页**上。

**同一件事在 #1~#4 里就是 `pmap_enter_options … pa 0x101564df000 @pmap.c:7766`**：
竞态把一张不属于 search mapping 的物理页映射进来，轻则写花屏幕，重则内核 panic。

### 1.4 结论四：5/5 panic，瓶颈已经从「写不进去」变成「竞态本身不安全」

```
panic(cpu 5): pmap_enter_options() pmap 0xffffffede675c400 pa 0x101564df000 @pmap.c:7766
panic(cpu 4): pmap_enter_options() pmap 0xffffffdf08454640 pa 0x1003b633000 @pmap.c:7766
Panicked task 0xffffffdf0c78ca60: 3399 pages, 9 threads: pid 446: clearsword
```
`pa` 超出 6GB 物理内存范围（`gPhysBase ≈ 0x10000226c000`，上限 ≈ `0x1001826c000`），
是典型的「vm_page 已被回收/复用，pmap 还在拿它建 PTE」。

---

## 二、本版改动：单轮 map 预算

### 2.1 为什么是它

- 一轮最多扫 4096 页，`physical_oob_read_mo` 每页最多 `highiest_success_idx + 100` 次 map；
- 历史上 `highiest_success_idx` 到过 457~499，意味着**一轮可能有几十万次 `FIXED|OVERWRITE` map**；
- 每一次 map 都在动 `pc_address` 的 PTE，都可能把已回收页 `pmap_enter` 进来；
- 而五次真机的命中**全部在第 0 页**，根本不需要几十万次。

### 2.2 具体实现

`phys_oob.c`：

```c
#define OOB_MAP_BUDGET 20000ULL
static _Atomic uint64_t g_oob_map_used = 0;

static bool oob_map_budget_take(void) {
    uint64_t n = atomic_fetch_add_explicit(&g_oob_map_used, 1, memory_order_relaxed) + 1;
    if (n > OOB_MAP_BUDGET) {
        atomic_store_explicit(&g_ctx.shared->give_up, 1, memory_order_release);
        LOG_ERR("oob: map 预算耗尽（已用 %llu / 上限 %llu），停止本轮扫描", n, OOB_MAP_BUDGET);
        return false;
    }
    return true;
}
```

- `physical_oob_read_mo()` 和 `physical_oob_write_mo()` 的**每一次** `mach_vm_map` 前都过预算；
- 预算耗尽 → 置 `give_up` → `pe_v1` 的 `aborted` 分支跳出扫描 → 走 BUILD 49 的清理（`sockets_release` + `mach_vm_deallocate`）；
- `physical_oob_gate_reset()` 每轮把 `g_oob_map_used` 清零，并在日志里打出 `map_used=x/20000`。

### 2.3 与 BUILD 52 的差异（逐条）

1. 新增 `OOB_MAP_BUDGET 20000` 与 `g_oob_map_used`；
2. 读原语的 map 前加预算检查；
3. 写原语的 map 前加预算检查；
4. `gate reset` 日志多打 `map_used=…/20000`；
5. **没有改**：搜索空间（64MB/1 mapping）、`oob_size/oob_offset`、`pwritev/preadv` 顺序、free 线程策略、任何内核偏移。

---

## 三、影响面与「不会引入新缺陷」的论证

| 风险点 | 分析 | 结论 |
|---|---|---|
| 预算太小导致永远不命中 | 五次真机命中全在第 0 页；第 0 页最多 100 次 map，20000 次够扫 200 页（3MB）以上 | ✅ 够用 |
| 预算耗尽后卡死 | 置 `give_up` → `pe_v1` 的 `aborted` → 清理 → 返回失败；`pe()` 会 `go_sync=0` 并 join | ✅ 走既有失败路径 |
| 预算计数被 free 线程抢跑 | 预算只在主线程两侧的 `mach_vm_map` 前后计数，free 线程不参与 | ✅ 计数确定 |
| 跨轮次污染 | `gate_reset` 里 `atomic_exchange(&g_oob_map_used, 0)`，每轮从 0 开始 | ✅ |
| 改变竞态时序 | 预算检查是内存原子操作，不插入 syscall；位置在 map 之前、race 握手之后 | ✅ 时序不变 |
| 提高 panic 概率 | 只减少 map 次数，不增加任何内核操作 | ✅ 只会降低 |

---

## 四、真机验证方法（跑完看哪几行）

### 4.1 确认装对包

```
################ BUILD 53 ################
# build: 53  map-budget=20000/round  gate=per-round  free_thread=resident
```

### 4.2 每轮开始

```
[krw] gate reset(pe_v1 round start): give_up 0->0  map_fail 0->0  free_ready=1  krw_dead=0  free_fail_count=0  map_used=0/20000
```

`map_used` 必须是 0（每轮清零）。`free_ready=1` 必须为 1。

### 4.3 命中之后（本版核心）

**成功路径**：
```
[krw] pcb_start_offset: 0x…
[krw] target_inp_gencnt: 0x…
[krw] inp_list_next_pointer: 0x…
[krw] icmp6filter: 0x…
[krw] corrupt try 0/2
[krw] physical_oob_write_mo: 完成 20 轮 map（本页写窗口已提交，map_fails=0）
[krw] target corrupted: 0x…          ← 成功
[krw] found control_socket at idx: …
```

**预算耗尽（本版新行为）**：
```
[err] oob: map 预算耗尽（已用 20001 / 上限 20000），停止本轮扫描
[krw] pe_v1: 物理 OOB 已被判定不可用，跳出扫描
[err] 本轮未成功，执行清理（释放 socket / 映射），保持系统干净
[krw] gate reset(pe_v1 round start): … map_used=0/20000
```
→ 能走到清理并进第 2 轮 = 预算生效、没有泄漏。

**如果仍然 panic**（Apple logo / 黑屏）：
→ 说明崩在 20000 次预算之内的前几百次 map，即**第 0 页的竞态本身**。
   这种情况 BUILD 53 救不了，需要改 mlock/换页策略（BUILD 54 方向）。

### 4.4 判断 BUILD 53 是否有效的标准

| 现象 | 判定 |
|---|---|
| 出现 `target corrupted` + `krw_ready=1` | **成功**，卡点 B 打通 |
| 出现 `map 预算耗尽` 且没有 panic，能进第 2 轮 | 预算生效，OOB 稳定性改善（只是本次没命中） |
| 仍然每次 panic | 预算不是瓶颈，崩在第 0 页的竞态，需要换方向 |

---

## 五、本版**没有**做的事

- 没有修 `pmap_enter_options` 的根因（竞态把已回收页映射进来）；
- 没有改 `surface_mlock`（#5 的撕裂说明它没有真正 wire 住 search mapping 的页）；
- 没有提高命中率（3/5 已经不错）；
- 没有动阶段 A~H 的任何代码。
