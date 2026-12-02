# BUILD 52 说明 —— 卡点 A 的根因与修复（give_up 生命周期）

> 本版**只改一个变量**：`give_up` 的语义。
> 不碰任何内核偏移，不改物理 OOB 的竞态时序，不改搜索空间大小，不改 socket 喷洒数量。
> 目标不是「提高成功率」，而是「让写原语真的被执行」，并把失败原因变成可归因的日志。

---

## 一、结论先说

BUILD 51 的 `corrupt: 第 0 次写失败` **不是竞态失败，是写原语在函数入口被短路了**，
短路条件只有一个：`g_ctx.shared->give_up == 1`。

`give_up` 一旦置 1，本进程内**永远不会再被清零**，于是：

- `physical_oob_read_mo()` 入口 `return KERN_FAILURE`
- `physical_oob_write_mo()` 入口 `return KERN_FAILURE`
- 两个入口**都不打日志**

所以日志里只能看到上层 `socket.c` 的那句「第 0 次写失败，放弃本页」，
看不到任何 `physical_oob_write_mo: …` 的内部错误 —— 这正是入口短路的指纹。

---

## 二、日志证据链（为什么只能是 give_up）

BUILD 51 真机日志（卡点 A）：

```
[krw] corrupt try 0/2
[err] corrupt: 第 0 次写失败，放弃本页
[krw] failed to corrupt control_socket at idx: 0x5b5
```

### 2.1 第一行到第二行之间没有任何 `physical_oob_write_mo` 日志

`physical_oob_write_mo()` 一共有 6 个失败出口，其中 3 个会打 `LOG_ERR`：

| 出口 | 是否打日志 |
|---|---|
| `!KRW_ALIVE()` | ❌ 静默 |
| `give_up == 1` | ❌ 静默 |
| 入口之后的 `!KRW_ALIVE()` | ❌ 静默 |
| 看门狗 2 秒超时 | ✅ `physical_oob_write_mo: 看门狗超时 2s…` |
| `race_sync` 20000 次自旋未归零 | ✅ `physical_oob_write_mo: race_sync 未归零` |
| `mach_vm_map` 连续 3 次失败 | ✅ `physical_oob_write_mo: mach_vm_map: …` |

真机日志里三条 `✅` 一条都没有 → 失败发生在**前三个静默出口**。

### 2.2 排除 `!KRW_ALIVE()`

`g_krw_dead` 只有 `KRW_FAIL()` 能置位，全项目调用点只有：

- `krw.c` 的四个 socket 原语（`set_target_kaddr` / `early_kread` / `early_kwrite32bytes`）—— 这些只在 OOB **成功之后**才会被调用；
- `phys_oob.c: initialize_physical_read_write()` 创建 PurpleGfxMem 映射失败时；
- `socket.c: krw_sockets_leak_forever()` —— OOB 成功之后。

而本轮日志已经走到「找到 PCB、进入 corrupt」（`idx: 0x5b5`），说明：

- `initialize_physical_read_write()` 是成功的（否则 `pe_v1` 在第一行就 return，不会有扫描）；
- 还没有进入任何 socket 原语（那要等 corrupt 成功之后）。

**所以 `g_krw_dead == 0`，`KRW_ALIVE()` 为真。**

### 2.3 只剩 `give_up == 1`

三个静默出口排除两个，唯一剩下的就是它。

### 2.4 为什么读能成功、写却被短路？

`give_up` 的三个置位点：

1. `free_thread.c` — free 线程连续 3 次 `mach_vm_map` 失败 → `give_up = 1` 并 `break` 退出；
2. `phys_oob.c` 读原语 — `race_sync` 20000 次自旋未归零 → `give_up = 1`；
3. `phys_oob.c` 读原语 — `mach_vm_map` 连续 3 次失败 → `give_up = 1`。

第 2、3 条都会打 `LOG_ERR`（真机日志里没有），所以只可能是第 1 条：
**free 线程在第 N 次竞态里 map 失败，计数到 3，置 `give_up` 并退出。**

时序完全自洽：

```
free 线程：第 3 次连续 map 失败 → 置 race_sync = 0 → 置 give_up = 1 → break 退出
主线程  ：看到 race_sync 归零 → 自己做 mach_vm_map（成功）→ marker 变了
        → physical_oob_read_mo 判定「读成功」→ 扫描 PCB → 命中 idx 0x5b5
        → 调 physical_oob_write_mo → 入口 give_up == 1 → 静默 return KERN_FAILURE
```

也就是说：**读成功是「free 线程死前最后一次换页」的余晖，写从一开始就不可能执行。**

### 2.5 为什么 BUILD 51 特别容易触发

BUILD 50/51 把搜索空间从 128MB 改成 64MB，`mlock` 失败就跳过 mapping。
更重要的是：**BUILD 51 从未给 free 线程的 map 失败做过任何「可恢复」设计** ——
连续 3 次失败即判死，而 `mach_vm_map(VM_FLAGS_FIXED|OVERWRITE)` 与主线程抢同一个
`pc_address`（32KB），抖动是常态，不是异常。

---

## 三、本版改动（一个变量：give_up 的生命周期）

### 3.1 改动清单

| 文件 | 改动 | 性质 |
|---|---|---|
| `common.h` | `free_thread_shared_t` 增加 `_Atomic int free_ready`；`give_up` 注释改为「可复位」 | 结构 |
| `free_thread.c` | map 失败不再置 `give_up`、不再 `break`；收到 `give_up` 只让出 CPU 不退出；补参考实现的空对象守卫；启动等待加 5s 超时；空闲不再自杀 | **行为（唯一变量）** |
| `phys_oob.c` | 新增 `physical_oob_gate_reset()`；读/写入口短路时打印原因（各只打一次）；写原语完成时补一行完成日志 | 复位 + 观测 |
| `phys_oob.h` | 导出 `physical_oob_gate_reset()` | 声明 |
| `poc.c` | `pe_v1` 每轮开始前 `physical_oob_gate_reset()`；BUILD 52 指纹 | 调用点 |
| `socket.c` | 两句误导性日志改文案（`failed to corrupt control_socket` 实际是「找到了但没写进去」） | 纯文案 |

### 3.2 为什么这样就够了

`give_up` 在本版之后**只有一个可能的置位来源**：读原语的 `race_sync` 超时 /
读原语 `mach_vm_map` 连续失败（这两个都带日志，且只在「本轮」有效）。
free 线程不再置位、不再退出，所以：

- 即使某一轮被判定不可用，下一轮 `gate reset` 清零后**可以重来**；
- free 线程常驻，`race_sync` 永远有人清零，不会出现「主线程自旋 20000 次」的死局；
- 写原语入口不再被静默短路，`corrupt try 0/2` 之后一定会看到
  `physical_oob_write_mo: 完成 20 轮 map` 或它的具体错误行。

### 3.3 与 BUILD 51 的差异（逐条）

1. `free_thread.c` 不再有 `give_up = 1`（BUILD 51 第 94 行）；
2. `free_thread.c` 不再有 `break`（BUILD 51 第 95 行）；
3. `free_thread.c` 补上 `target_object == MACH_PORT_NULL` 守卫（参考实现 `darksword.m:356` 有，BUILD 51 漏了）；
4. `free_thread.c` 空闲 60s 不再退出（BUILD 44 的 60s 超时会让「喷 22528 个 socket > 60s」的机型直接失去 free 线程）；
5. `pe_v1` 每轮开始清零 `give_up` 与 `g_oob_map_fail`；
6. **没有改**：搜索空间、`MAX_SOCKETS_COUNT`、`surface_mlock` 时机、`pwritev/preadv` 顺序、`oob_size/oob_offset`、任何内核偏移。

---

## 四、影响面与「不会引入新缺陷」的论证

| 风险点 | 分析 | 结论 |
|---|---|---|
| `pthread_join` 挂死 | free 线程只认 `go_sync == 0` 退出；`pe()` 失败分支已置 `go_sync=0` | ✅ 不会 |
| initialize 失败导致 join 挂死 | 启动等待加 5s 超时，超时自退 | ✅ 已修（BUILD 51 的隐患） |
| free 线程空转烧 CPU | 等待 `race_sync` 用 `sched_yield()`（原设计）；`give_up` 分支 1ms `nanosleep` | ✅ 可接受 |
| 竞态窗口被日志拖慢 | free 线程只在**第 1 次** map 失败打一行；后续静默计数；`gate reset` 在轮开始前（不在竞态窗口内） | ✅ 与 BUILD 51 同级或更低 |
| 写原语卡死 | 看门狗 2s + `race_sync` 20000 自旋 + `write_map_fails >= 3` 三重保护，全部保留 | ✅ 未改 |
| 内核 panic 概率上升 | 本版不改变任何内存访问模式；`mach_vm_map` 的参数与调用次数完全不变 | ✅ 不变 |
| 上一轮失败状态污染下一轮 | 正是本版要解决的问题：`gate reset` 清 `give_up` / `g_oob_map_fail`；socket 与 mapping 仍按 BUILD 49 策略释放 | ✅ 改善 |
| 失败后泄漏 | `sockets_release()` + `mach_vm_deallocate()` 路径未改 | ✅ 不变 |

---

## 五、真机验证方法（跑完看哪几行）

### 5.1 第一屏（确认装对包）

```
################ BUILD 52 ################
# build: 52  gate=per-round  free_thread=resident  write-diag=on
# fix7: give_up 从进程级死刑改为轮次级信号（free 线程常驻 + 每轮 gate reset）
```

### 5.2 OOB 阶段（关键三行）

```
[krw] pe_v1: 第 1/2 轮物理 OOB 尝试
[krw] free_thread: 进入主循环（常驻模式）target=0x… size=0x8000
[krw] gate reset(pe_v1 round start): give_up 0->0  map_fail 0->0  free_ready=1  krw_dead=0  free_fail_count=0
```

判读：

| 行 | 含义 | 异常时怎么办 |
|---|---|---|
| `free_ready=1` | free 线程已在主循环 | `0` = 线程没起来（initialize 失败或 5s 超时），看上面有没有 `free_thread: 等 free_thread_start 超时` |
| `give_up 0->0` | 本轮开始时 gate 是干净的 | `1->0` = 上一轮被判死过（本版可恢复，属正常） |
| `krw_dead=0` | `KRW_ALIVE()` 为真 | `1` = PurpleGfxMem 初始化就失败了，看 `create_physically_contiguous_mapping` 那行 |

### 5.3 找到 PCB 之后（本版的核心验证点）

**成功路径**：

```
[krw] pcb_start_offset: 0x…
[krw] target_inp_gencnt: 0x…
[krw] corrupt try 0/2
[krw] physical_oob_write_mo: 完成 20 轮 map（本页写窗口已提交，map_fails=0）
[krw] target corrupted: 0x…            ← 写进去了
[krw] found control_socket at idx: 0x…
```

→ `target corrupted` 出现 = 卡点 A 解决，直接进 `krw_ready=1`。

**仍然失败，但原因现在可见**（三种，互斥）：

| 日志 | 含义 | 下一步（BUILD 53 方向） |
|---|---|---|
| `physical_oob_write_mo: 入口短路 give_up=1` | gate 在 corrupt 之前又被置位（只可能来自读原语的两次失败） | 查它上面那行 `race_sync 未归零` / `连续 3 次映射失败` |
| `physical_oob_write_mo: 看门狗超时 2s` | 写原语 20 轮 map 超过 2 秒 | 放宽看门狗 / 降低每轮 map 次数 |
| `physical_oob_write_mo: 完成 20 轮 map` 但下面 `corrupt: 写/读回校验未通过` | **写执行了，但竞态没换页成功** | 这才是真正的「成功率」问题，转去调 free 线程重试策略 / mlock 时机 |

第三行是最有价值的分界：它把「没执行」和「执行了但没中」彻底分开。

### 5.4 结束行

```
[krw] corrupt: 写/读回校验未通过（PCB 已定位成功，失败的是写入这一步）
[err] 本轮未成功，执行清理（释放 socket / 映射），保持系统干净
[krw] gate reset(pe_v1 round start): give_up …（第 2 轮）
```

→ 能进第 2 轮 = 清理路径正常，没有泄漏。

---

## 六、本版**没有**做的事（避免误判）

- 没有提高 25% 的 OOB 成功率；
- 没有改搜索空间 / socket 数量 / mlock 时机；
- 没有改任何内核偏移；
- 没有进入阶段 H 的 GWorld 定位。

先把「写原语到底有没有执行」这件事变成确定事实，再谈成功率。
