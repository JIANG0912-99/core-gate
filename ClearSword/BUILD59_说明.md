# BUILD 59 说明 —— 修 BUILD 58 的致命错误：iov 要跟着 offset 走，不是拉长

> 本版**只改一个机制**：`iov_base` 与文件 offset 都随 `oob_offset` 平移，`iov_len` 固定为 `oob_size`。
> `oob_offset` 的 4 选 1 轮换、`oob_size=0xf00`、预算 200000 全部保留。

---

## 一、BUILD 58 四次真机：4/4 黑屏

四个录屏（20:44 前后）全部是启动 → 打印版本头 → 3 秒内黑屏。

### 1.1 我的设计错在哪

BUILD 58 只改了 `oob_offset`，**但 iov 仍是固定的**：

```c
// BUILD 58（错）
g_ctx.iov.iov_base = pc_address + 0x3f00;      // 固定
g_ctx.iov.iov_len  = offset + size;            // ← 随 offset 线性增长
pwritev(read_fd, &iov, 1, 0x3f00);
```

`pwritev` 从 `pc_address + 0x3f00` 起写 `iov_len` 字节到文件，所以：

| `oob_offset` | `iov_len`（写量） | 对应历史结论 |
|---|---|---|
| 0x100 | 0x1000 | 11 次 0 崩 |
| 0x1000 | 0x1f00 | 超过 0x1700（3 次 3 崩） |
| 0x1f00 | 0x2e00 | 更大 |
| 0x2e00 | 0x3d00 | ≈ BUILD 56 的 0x4000（4 次 4 崩） |

**4 个 offset 里有 3 个的写量都超过了已知的崩点**，所以 4 次运行理论上有 `1-0.25⁴ ≈ 99.6%` 的概率至少崩三次。
实测 4/4 黑屏，完全符合。

**「换位置」这个方向是对的，但实现错了——换位置不能靠拉长 iov。**

---

## 二、本版修复

```c
// BUILD 59（对）
g_ctx.iov.iov_base = pc_address + 0x3f00 + offset;   // 跟着 offset 平移
g_ctx.iov.iov_len  = size;                            // 恒定 0xf00
pwritev(read_fd, &iov, 1, 0x3f00 + offset);           // 文件 offset 同步平移
```

写原语同样处理：

```c
g_ctx.iov.iov_base = pc_address + 0x3f00 + offset;
g_ctx.iov.iov_len  = size;
pwrite(write_fd, buffer, size, 0x3f00 + offset);
preadv(write_fd, &iov, 1, 0x3f00 + offset);
```

### 2.1 边界核对（最坏 offset = 0x2e00）

| 量 | 计算 | 结果 |
|---|---|---|
| `iov_base` | `pc_address + 0x3f00 + 0x2e00 = pc_address + 0x6d00` | — |
| `iov_len` | `0xf00` | 写量**恒定** |
| iov 范围 | `[0x6d00, 0x7c00)` | < 0x8000 ✓ |
| `pread` | 文件 `0x6d00` 起读 `0xf00` | `[0x6d00, 0x7c00)` ✓ |
| `pwrite` | 文件 `0x6d00` 起写 `0xf00` | 同上 ✓ |

### 2.2 与 BUILD 58 的关键差别

| | BUILD 58 | BUILD 59 |
|---|---|---|
| 写量 | `0x1000 ~ 0x3d00`（随 offset 增长） | **恒定 0x1000** |
| 窗口位置 | 随 offset 移动 | 随 offset 移动 |
| 预期稳定性 | 3/4 抽到崩点 | 等同 BUILD 55（11 次 0 崩） |

**这才是「窗口不变、位置轮换」的正确实现。**

---

## 三、真机验证方法

### 3.1 确认装对包

```
################ BUILD 59 ################
# build: 59  oob=0xf00  offset-rotate=4  iov-follows-offset  map-budget=200000
```

### 3.2 关键行

```
[krw] oob window: offset=0x… size=0xf00（4 选 1 轮换，多次运行覆盖整页）
```

**每次运行 offset 应该不同**（0x100 / 0x1000 / 0x1f00 / 0x2e00）。

### 3.3 结局

| 现象 | 含义 | 下一步 |
|---|---|---|
| 看到 `gate reset … map_used=0/200000` | 修复成功，0xf00 的写量 + 移动窗口 | 记 offset，继续跑 |
| 仍然 3 秒黑屏 | 移动窗口本身不安全（不只是写量） | 停止，回退固定 offset=0x100 |
| `target corrupted` | 打通 | 进阶段 A~H |

### 3.4 跑法

**跑 4 次，每次记 `oob window: offset=`。**

- 4 次覆盖 4 个不同位置后，页内累计覆盖率 ≈ 96%；
- 只要能看到 `gate reset` 那一行，就说明写量恒定这一招成立，后面就是纯运气问题。

---

## 四、如果 BUILD 59 也崩

那就说明**问题不在写量，而在「移动 iov_base」本身**——`pwritev` 的起始地址不在 `0x3f00`，可能让 `cluster_write_contig` 走出不同的分支。

那时候的唯一保留方案是：

```c
g_ctx.oob_offset = 0x100;   // 固定
g_ctx.oob_size   = 0xf00;   // 固定
```

也就是 BUILD 55 的配置——**11 次 0 崩，但页内覆盖永远 23%，命中只能靠运气**。
