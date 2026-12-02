# BUILD 54 说明 —— 预算 20000 → 100000（BUILD 53 五次实测驱动）

> 本版**只改一个变量**：单轮 `mach_vm_map` 预算（20000 → 100000）。
> 另加一行「扫到第几页」的日志（纯观测，不改行为）。

---

## 一、BUILD 53 五次真机数据

| # | `highiest_success_idx` | `success_read_count` | `free_ready`(gate 时) | 结果 |
|---|---|---|---|---|
| 1 | 234 | 12 | 1 | 不崩 / 不命中 |
| 2 | 324 | 12 | 1 | 不崩 / 不命中 |
| 3 | 357 | **57** | 0 | 不崩 / 不命中 |
| 4 | 178 | 12 | 1 | 不崩 / 不命中 |
| 5 | 159 | 14 | 0 | 不崩 / 不命中 |

### 1.1 稳定性：5/5 不崩（BUILD 53 的核心成果）

五次全部走到 `本轮未成功，执行清理` → `pe_v1 失败 kr=5` → `clearsword_run() returned 5`，
没有一次 Apple logo / 黑屏 / `pmap_enter_options`。**20000 次 map 的单轮暴露是安全的。**

`free_ready=0` 的两次是时序：`gate reset` 在 `pe_v1` 轮首执行，free 线程随后才被调度进主循环
（下一行就是 `free_thread: 进入主循环`），不是故障。

### 1.2 命中率：5/5 不命中，且原因可量化

20000 次 map 只换来 **12~57 次**真正换页（`pwritev` 在换页瞬间 EFAULT）：
**成功率 ≈ 0.06%**，五次高度稳定。

每次成功读只有 `oob_size = 0xf00` 字节，而 `seeking_offset` 每次 +`0x4000`，
**中间漏掉 0x3100 字节，覆盖率 0xf00/0x4000 ≈ 23%**。

所以 20000 次预算的实际覆盖：

| 成功读次数 | 数据量 | 占 64MB 搜索空间 |
|---|---|---|
| 12 | 46 KB | 0.07% |
| 57 | 219 KB | 0.33% |

**拿 0.07% 的覆盖率去找 9MB 的 inpcb，不命中是数学必然。**

### 1.3 修正 BUILD 52 的误判

BUILD 52 三次命中都显示 `pcb_start_offset: 0` 或 `0xc00`，当时判断为
「第 0 页碰巧有 inpcb，概率 60%」。**五次 BUILD 53 全空推翻了这个判断**：
真实命中位置不在前 250 页（4MB）内，BUILD 52 是无限重试跑到后面才撞上的。
**BUILD 52 的 3/5 命中 = 几十万次 map 的产物，不是第 0 页的运气。**

---

## 二、本版改动

### 2.1 预算 20000 → 100000

`phys_oob.c`：

```c
#define OOB_MAP_BUDGET 100000ULL
```

预期（按 0.06% 换页率、23% 覆盖率线性外推）：

| 预算 | 预期成功读 | 覆盖 | 占 64MB | 预期耗时 |
|---|---|---|---|---|
| 20000（BUILD 53） | 12~57 | 46~219 KB | 0.07~0.33% | 0.5~1s |
| **100000（BUILD 54）** | **60~285** | **230KB~1.1MB** | **0.35~1.7%** | **3~5s** |

### 2.2 加一行覆盖率日志

`poc.c` 的 `aborted` 分支：

```c
LOG_K("pe_v1: 物理 OOB 已被判定不可用，跳出扫描（已扫 offset=0x%llx，第 %llu/%llu 页，本轮成功读 %llu 次）",
      seeking_offset, seeking_offset / vm_page_size,
      search_mapping_size / vm_page_size, g_ctx.success_read_count);
```

纯观测，下一次就知道 100000 次到底扫到了第几页，不用再靠 0.06% 反推。

### 2.3 没有改的

- 搜索空间（64MB / 1 mapping）
- `oob_size=0xf00` / `oob_offset=0x100` / `seeking_offset` 步长 `0x4000`
- `pwritev`/`preadv` 顺序、free 线程策略、gate 语义
- 任何内核偏移

---

## 三、风险与回退

| 风险 | 说明 | 回退 |
|---|---|---|
| 100000 次 map 触发 panic | BUILD 52 的 5/5 panic 是无限预算下发生的；BUILD 53 的 20000 次 5/5 不崩。100000 次是 5 倍暴露，**拐点可能在 20000~100000 之间** | 崩了就把 `OOB_MAP_BUDGET` 改成 60000，再测 |
| 耗时变长 | 预期 3~5 秒，可接受 | — |
| 预算耗尽后清理 | 走 BUILD 49 的 `sockets_release` + `mach_vm_deallocate`，未改 | — |

---

## 四、真机验证方法

### 4.1 确认装对包

```
################ BUILD 54 ################
# build: 54  map-budget=100000/round  gate=per-round  free_thread=resident
```

### 4.2 每轮开始

```
gate reset(pe_v1 round start): … free_ready=1  krw_dead=0  map_used=0/100000
```

`free_ready` 若是 0，看下一行有没有 `free_thread: 进入主循环`（有就正常）。

### 4.3 结局分三种

| 日志 | 含义 | 下一步 |
|---|---|---|
| `target corrupted` + `krw_ready=1` | **打通** | 进阶段 A~H |
| `oob: map 预算耗尽（已用 100001 / 上限 100000）` + `已扫 offset=0x… 第 N/4096 页` | 预算生效、没崩、覆盖率提高 | 看 N 是多少：N 大说明扫得深，可继续提预算；N 小说明单页耗时高 |
| **Apple logo / 黑屏 / 撕裂** | 100000 次触发了 panic | 回退 60000 |

### 4.4 重点看这一行

```
[krw] pe_v1: 物理 OOB 已被判定不可用，跳出扫描（已扫 offset=0x…，第 N/4096 页，本轮成功读 M 次）
```

- `N` = 实际扫到的页号。100000 次预算如果只到第 200 页，说明 `highiest_success_idx` 太大（单页耗时高）；
- `M` = 成功读次数，应该显著大于 BUILD 53 的 12~57。

这两个数字决定 BUILD 55 是「继续加预算」还是「改覆盖策略（`oob_size` / step）」。
