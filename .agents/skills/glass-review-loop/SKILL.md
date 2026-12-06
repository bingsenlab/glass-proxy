---
name: glass-review-loop
description: Autonomous, bounded review-fix convergence loop for GlassProxy changes (branches, milestones, PR diffs). Use when reviewing a feature branch or milestone (e.g. "review v0.3", "做 code review", "自闭环审查"), enforcing a 3-round funnel cap, finding ledger, architecture-reflection circuit breaker, and extreme edge-case dismissal rules.
---

# GlassProxy 自闭环 Review-Fix 工作流

本 Skill 沉淀自 GlassProxy v0.1 / v0.2 多轮 Codex 审查的真实复盘，目标是用**收敛漏斗 + 裁决台账 + 架构熔断器**达成审查-修复自闭环：既抓住真正高风险的缺陷，又杜绝无休止的“打地鼠”补丁膨胀（例如早期 `cert.rs` 膨胀至 2,182 行、`ca_bundle.py` 膨胀至 1,122 行、以及跨轮次反复拉扯与威胁模型漂移）。

执行本流程前，必须同时读取同目录的 [TRIAGE.md](TRIAGE.md)，以其中的分级矩阵、架构反思熔断条件和极端边界忽略规则为唯一裁决依据。

---

## 核心原则

1. **单向收敛漏斗，最多 3 轮（Hard Cap = 3）**：每轮审查范围单调缩小、准入门槛单调抬高，严禁同口径反复全量重审。
2. **独立上下文审查**：每轮审查优先派发**全新上下文的只读子代理**（`research`），避免作者思维惯性自我放行；若当前环境不支持子代理，则显式切换至“独立审阅视角”按检查表逐项核对。
3. **裁决台账防失忆（Finding Ledger）**：维护本轮会话的发现台账，每条问题标记唯一编号（`F-01`, `F-02`, ...）与状态（`FIXED` / `DEFERRED` / `DISMISSED` / `ARCH_STOP`）。后续轮次必须把台账传给审查方——已 `DISMISSED` 或 `DEFERRED` 的条目除非有**新的反证事实**，否则严禁重复提出。
4. **先判根因再写补丁**：修复前先过一遍架构反思熔断检查；能用更干净的边界收敛问题，就不靠层层防御性补丁掩盖。
5. **诚实自闭环**：触发收敛条件后直接运行全量验证、提交并输出终版报告，**不要**每修完一轮就停下来问用户“是否继续下一轮审查”。只有在触发**架构熔断**或**高风险/不可逆变更边界**时才中止并请示用户。

---

## Step 0：锁定审查基线与台账

1. 确定固定对比基线：
   - 分支评审默认使用 `git merge-base main HEAD`（即 `main...HEAD`）；若用户指定 commit/tag，则以指定基点为准。
   - 运行 `git diff --stat <base>...HEAD` 与 `git log --oneline <base>..HEAD` 掌握变更全貌。
2. 确定规格权威源（Spec Source）：
   - 查找本次变更对应的设计文档（如 `docs/v0.3-*.md`、`docs/architecture.md`）以及 `SECURITY.md`。
3. 初始化会话内的 **Finding Ledger**（可放内存或临时记录），字段包含：`ID | Round | Severity | Location | Summary | Decision | Rationale`。

---

## Step 1：Round 1 — 独立双轴全量审查与高价值修复

### 1.1 并行派发双轴只读审查（Fresh Context）

并行启动两个独立 `research` 子代理，限定其仅基于 `<base>...HEAD` 的 diff 与相关真实源码作证（每条发现必须附具体文件路径、行号、触发路径与复现机理，禁止泛泛猜测）：

- **Reviewer A（正确性、安全边界与运行时稳定性）**
  - 聚焦 [TRIAGE.md](TRIAGE.md) 中的雷区 1、2、4、5：系统代理/进程/锁/`runtime.json` 清理、3-tier Token/Origin/权限/脱敏/SSRF 防护、并发与生命周期竞态、无界 I/O/UTF-8 切片/跨平台（macOS & Windows）安全。
  - 明确告知：遵循 `SECURITY.md` 的**本地单用户开发工具威胁模型**，主动过滤不需要修的极端理论边界。
- **Reviewer B（规格一致与跨层契约对齐）**
  - 聚焦 [TRIAGE.md](TRIAGE.md) 中的雷区 3、6：对照设计文档逐条核验核心契约；比对 Rust（`glass-core`/`glass-cli`/`src-tauri`）↔ Python（`glass_engine`）↔ TypeScript（`src/`）↔ CLI/SKILL/文档 的字段名、错误码、退出码、脱敏逻辑、查询语义与 UI 行为一致性；检查回归测试盲区。

### 1.2 独立核实与裁决（Triage）

收到两份审查报告后，主代理**必须亲自读取涉事源码核实**每一条发现（禁止盲信子代理结论），按 [TRIAGE.md](TRIAGE.md) 逐条归类入账：

- **P0 / P1**：默认标记 `FIX`（除非触发架构熔断）。
- **P2**：仅在满足 **高 ROI（局部改动、低复杂度、明显提升正确性/可维护性）** 时在 Round 1 标记 `FIX`；其余标记 `DEFERRED` 并记录简短理由。
- **极端边界 / 误报 / 超出威胁模型 / 纯风格偏好**：标记 `DISMISSED`，写明命中哪条忽略判据。

### 1.3 架构反思熔断检查（Patch vs. Architecture Gate）

在动手修改前，对照 [TRIAGE.md](TRIAGE.md) 的 **4 条架构熔断触发器** 审视所有 `FIX` 条目：
- 若未触发熔断 → 直接进入最小半径修复，为每个 P0/P1 修复补充针对性回归测试，运行受影响模块的测试。
- 若触发熔断 → 立即停止打补丁：
  - 属于**内部接缝问题**且不改外部契约、可在当前分支内用更少更清晰的代码根治 → 执行一次性小范围重构，并在台账标注 `ARCH_REFACTOR`。
  - 涉及**公开协议/跨里程碑设计/威胁模型变更** → 标记 `ARCH_STOP`，**立即中止循环**，向用户呈现根因分析与 2–3 个备选架构方案（含取舍与推荐项）。

> **快速闭环出口**：若 Round 1 没有任何 `FIX` 项（`0` 个 P0/P1 且无高 ROI P2），直接跳至 Step 4 验证并结束循环。

---

## Step 2：Round 2 — 缩容回归复审（Diff-Only + 涟漪检查）

仅在 Round 1 产生了代码改动时执行。

### 2.1 严格收窄审查范围

启动 1 个全新上下文的 `research` 子代理，仅提供：
1. Round 1 修复产生的 `git diff`（可对比 Round 1 之前的 commit，或工作区 diff）；
2. Round 1 修复清单（`FIXED`）以及已关闭台账（`DISMISSED` / `DEFERRED` 列表与理由）。

要求审查方**只回答三个问题**：
1. Round 1 每条 `FIXED` 是否真正从根因解决，对应回归测试是否有效（而非弱断言）？
2. Round 1 的修复本身是否引入了新的 `P0` / `P1` 回归、边界破坏或跨层不一致？
3. 被改动函数的直接调用方或共享不变量是否产生涟漪缺陷？

**硬约束**：Round 2 **禁止**重新翻炒台账中已 `DISMISSED`/`DEFERRED` 的议题（除非发现确凿的新反证），且**不接受**新的 P2 优化建议或风格挑刺（新发现的 P2 一律直接记入 `DEFERRED`）。

### 2.2 复审裁决与熔断检测

- 若发现 **0 个新的 P0/P1** → 达成**绿灯收敛（Clean Convergence）**，跳至 Step 4！
- 若有新的 P0/P1：
  - **强制检查**：该问题是否落在 Round 1 刚修过的同一模块/同一不变量/同一竞态上？若是，即命中“连续 2 轮同点复发”**架构熔断器**，必须停止打补丁，按 1.3 节做根因重构或向用户升级。
  - 若为独立的新回归 → 执行最小半径修复 + 补测，更新台账，进入 Round 3。

---

## Step 3：Round 3 — 终审收敛闸门（Last Resort，硬上限）

仅在 Round 2 产生了代码改动时执行，且为**最后一轮**。

1. 启动 1 个全新上下文的 `research` 子代理，**仅审查 Round 2 的修复 diff**，确认无新 P0/P1 回归且未破坏已有测试。
2. 裁决结果：
   - **0 个新 P0/P1** → 达成收敛，进入 Step 4。
   - **仍存在未收敛的 P0/P1** → **禁止进入 Round 4**！立即触发 `ARCH_STOP`，保留当前已验证状态，向用户汇报剩余阻断项、两轮尝试失败的根因与结构性解决建议。

---

## Step 4：全量验证、提交与交付报告

在循环绿灯收敛后，按修改涉及的子系统执行完整验证（若跨端改动则全部执行，绝不虚报）：

```bash
pnpm version:check
pnpm typecheck
pnpm test
pnpm build
pnpm engine:test
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

全部通过后：
1. 将本轮审查修复整理为清晰、原子的 commit（遵循仓库 Conventional Commits 惯例）。
2. 输出精炼的终版审查报告（简体中文），固定包含 5 节：
   - **收敛结论**：执行轮次（如 `2/3 轮绿灯收敛`）、对比基线、最终状态。
   - **已修复缺陷（FIXED）**：表格列出 `ID | 级别 | 模块 | 根因与修复要点 | 回归测试`。
   - **架构反思记录**：说明是否触发熔断；若有内部重构或观察到的架构隐忧，简明说明。
   - **已忽略 / 延后条目（DISMISSED / DEFERRED）**：列出被裁决为极端边界或延后的问题及一句话依据，确保决策透明、可追溯。
   - **验证证据**：列出实际运行并通过的命令与关键计数。
