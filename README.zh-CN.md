# agent-rag-preflight

[English](README.md) | 简体中文

**面向生产级 AI Agent 与 RAG 仓库的上线准入体检 Skill**（触发命令：`/preflight`）。

> **本地预扫与离线报告隐私边界**：Stage 1 预扫脚本（`prescan.py`）与 Stage 3 报告渲染器（`render_report.py`）均仅依赖 Python 标准库、零第三方包、零 API Key、零网络请求、无网页源码上传，自动跳过 `.env*`、私钥与服务账号 JSON，并对全部 JSON/HTML 输出执行全局密钥脱敏且严禁写入目标仓内。Stage 2 语义复核在你本机选用的宿主 Coding Agent（Claude Code / Codex / Cursor / 本地模型）内完成，遵循你所选宿主自身的数据隐私边界。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/preflight-report-dark.png">
  <img alt="agent-rag-preflight 离线单文件 HTML 上线准入报告预览" src="assets/preflight-report-light.png">
</picture>

## 为什么不用裸 Linter 或直接让模型盲审？

纯静态 LLM 扫描器在真实大仓里极易产生灾难级误报（把 LangChain `lc_secrets` 环境变量映射当泄露密钥、把参数化 SQL `IN ({placeholders})` 当 SQL 注入、把纯 CPU 分词循环当 Agent 死循环）；而直接用通用 Prompt 让模型裸审容易口径漂移、在大仓漏扫关键目录。

`agent-rag-preflight` 采用 **两段式核验 + 离线准入报告（Stage 1–3）**：

1. **Stage 1 · 零依赖本地预扫（`prescan.py`）**：按顶层目录轮询分配扫描配额（杜绝 `backend/` 饥饿截断 `frontend/`），默认排除 `tests/` 与 `examples/`，输出 10 条高置信 Python AST/密钥脱敏规则（**Tier A**）与 6 类跨文件候选调用点（**Tier B**）。
2. **Stage 2 · 宿主 Agent 强制语义复核（`SKILL.md`）**：由 Claude Code、Codex CLI、Cursor 或 Antigravity 回读上下游调用链、RLS 权限策略、审批中间件与沙箱边界，彻底排除误报后再给出上线准入裁决。
3. **Stage 3 · 离线单文件 HTML 上线准入报告（`render_report.py`）**：原子写入 `~/.agent-rag-preflight/<project>/report.html`（绝不写入目标仓内），提供 4 大生产雷区仪表盘、按雷区/严重度交互筛选、只读脱敏 `file:line` 源码摘录、Before/After 最小修复对照、已排除误报与未验证项台账、深浅双主题及一键复制 Markdown 准入结论。

## 覆盖范围（4 大生产雷区 · 16 条规则）

| 生产雷区 | Tier A（高置信确定性 AST / 脱敏规则） | Tier B（候选锚点 → 宿主语义复核） |
| :--- | :--- | :--- |
| **1. RAG 幻觉溯源与跨租户 ACL** | `R03` 整文件未切分直入向量库 | `R01` 向量检索租户过滤/RLS · `R02` 空检索拒答与来源引用 |
| **2. NL2SQL / Tool 写库安全** | `R04` 非参数化 SQL 拼接 · `R05` 工具模块裸 `eval`/`exec`/`shell=True` · `R07` 真实硬编码凭据 | `R06` 写操作 Tool 人工确认（HITL）与幂等键 |
| **3. 成本、缓存击穿与循环熔断** | `R08` System Prompt 含动态时间/UUID 击穿前缀缓存（越靠前损耗越大） · `R09` 含 LLM/Tool 调用的无界 `while True` · `R10` 缺 `recursion_limit` 或显式禁用 `max_iterations=None` · `R12` 裸 `json.loads` / 静默 `except: pass` | `R11` LLM 调用点与应用/网关预算熔断 |
| **4. 长任务恢复与 SSE 容灾** | `R13` `StateGraph.compile()` 缺持久化 Checkpointer 或生产误用 `MemorySaver` · `R14` Web 进程内全局可变会话状态 | `R15` SSE 断连上游止损与流式撤权 · `R16` 外调 HTTP 缺超时 |

## 快速安装与试跑

通过 [Agent Skills CLI](https://skills.sh) 一键安装（支持 Claude Code、Codex、Cursor、Antigravity）：

```bash
npx skills add xqnode/agent-rag-preflight -g
```

也可直接用本机 Python 3.10+ 运行 Stage 1 预扫（加 `-B` 禁写 `.pyc`，无需安装任何依赖）：

```bash
python -B skills/agent-rag-preflight/scripts/prescan.py /path/to/your-rag-or-agent-repo --pretty
```

使用内置正反例夹具一键验真（正例 100% 召回、反例 0% Tier A 误报）：

```bash
python -B skills/agent-rag-preflight/scripts/prescan.py fixtures/vulnerable-rag-agent --pretty
python -B skills/agent-rag-preflight/scripts/prescan.py fixtures/safe-anti-fp-patterns --pretty
```

将 Stage 2 核验后的 `report_input.json` 渲染为离线单文件 HTML 准入报告（支持 `--project` 只读脱敏摘录代码与 `--open` 浏览器打开）：

```bash
python -B skills/agent-rag-preflight/scripts/render_report.py ~/.agent-rag-preflight/<project>/report_input.json --project /path/to/repo --open
```

## 3 大高星开源仓人工实审画廊（锁 Commit SHA）

查看 [`gallery/`](gallery/README.md) 获取 3 份逐行验真的「**开源框架默认单租户配置 vs 企业多租户上线差距对标**」报告样本 — 在线交互预览：[HKUDS/LightRAG](https://xqnode.github.io/agent-rag-preflight/gallery/lightrag/report.html)、[bytedance/deer-flow](https://xqnode.github.io/agent-rag-preflight/gallery/deer-flow/report.html)、[agentscope-ai/agentscope](https://xqnode.github.io/agent-rag-preflight/gallery/agentscope/report.html)（共扫描 3,021 个生产文件，记录 25 条显式核验排除项，并在实审过程中向官方提交 2 个真 Bug 修复 PR：[LightRAG #5196](https://github.com/HKUDS/LightRAG/pull/5196) 已合入、[AgentScope #4743](https://github.com/agentscope-ai/agentscope/pull/4743) 在审）。

## 开源边界与许可协议

- 仅做 Python AST 解析（JS/TS 仅提供轻量候选路径提示），不做重型多语言解析器，也不编造静态美元账单。
- 代码脚本（`skills/*/scripts/`、`tests/`、`scripts/`）采用 [MIT License](LICENSE)；规则与手册（`skills/*/SKILL.md`、`skills/*/references/`）采用 [CC BY 4.0](LICENSE-DOCS)。
- 延伸技术资料：[AI 工程教程与体系目录（青戈AI小栈）](https://ai.codenice.cn/tutorials?utm_source=github&utm_medium=preflight&utm_campaign=agent_rag_preflight)。
