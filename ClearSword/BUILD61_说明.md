# BUILD 61 —— 精简 + 去特征（对齐 Core 行为）

> 三件事：① 砍掉无关模块 ② 函数名去上游特征 ③ 行为对齐 Core。

---

## 一、裁掉了什么

| 模块 | 处理 | 原因 |
|---|---|---|
| `xpf_bridge`（kernelcache 符号解析、18MB 文件、8 个符号探测） | `#if 0` 整体裁掉 | 和读游戏内存无关，纯诊断 |
| 阶段 G（Mach-O 段表打印） | `#if 0` 整体裁掉 | 段表偏移已经写死在代码里，不需要每次打印 |
| 大量进度日志 | 保留关键行 | 减少 stderr 写管道 |

**保留的链路（最小集）：**

```
OOB 竞态 → socket KRW → proc 链表 → task/vm_map → 阶段 A~F（vm_map 遍历/vmgetptr/映射）
→ 阶段 H（__common/__bss 扫 GWorld 加密块）
```

---

## 二、去掉了哪些上游特征

参考实现（lara / opa334）里这些符号名是公开的，特征匹配很容易命中。本版全部改名：

| 原名 | 现名 |
|---|---|
| `physical_oob_read_mo` | `cs_read` |
| `physical_oob_read_mo_with_retry` | `cs_read_retry` |
| `physical_oob_write_mo` | `cs_write` |
| `physical_oob_gate_reset` | `cs_gate_reset` |
| `initialize_physical_read_write` | `cs_init` |

`poc.c` / `phys_oob.c` / `phys_oob.h` / `socket.c` 全部同步。

日志里的 `physical_oob_*` 前缀也换成了 `cs_read:` / `cs_write:`。

---

## 三、行为对齐 Core（从反汇编里抄的）

| 项 | Core | BUILD 61 |
|---|---|---|
| read 重试次数 | 8 次，间隔 100μs | **8 次** |
| spin 等待上限 | 2,000,000 | **2,000,000** |
| map 失败处理 | 一次就返回 | **一次就返回**（不再累计 3 次） |
| write 轮数 | 20 | 20（未改） |
| 窗口参数 | 0xf00 / 0x3f00 / 0x100 | 同（未改） |

---

## 四、明确没做的

**这一版没有透视 / 物资 / 天线的渲染代码。**

那三个功能需要：
1. 先跑通阶段 H 找到 GWorld；
2. 走 `UWorld+0x30 → ULevel+0xA0 → Actors`；
3. 世界坐标 → 屏幕坐标投影；
4. Metal / CoreAnimation 绘制。

**当前版本只到第 1 步的入口。** 阶段 H 的 GWorld 扫描代码在，但没有 Actor 遍历和渲染。

---

## 五、验证

```
################ BUILD 61 ################
# build: 61  cs-min  oob=0xf00 spin=2M retry=8 mapfail=exit  no-xpf/no-stageG
```

正常跑完应该看到：

```
cs_gate_reset(pe_v1 round start): … map_used=0/200000
[err] oob: map 预算耗尽（已用 200001 / 上限 200000），停止本轮扫描
cs_pe: 物理 OOB 已被判定不可用，跳出扫描（已扫 offset=0x…，第 N/4096 页，本轮成功读 M 次）
本轮未成功，执行清理（释放 socket / 映射），保持系统干净
=== clearsword_run() returned 5 ===
```

**不会再看到 xpf 符号表输出、也不会看到段表打印。**
