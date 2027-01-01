# KG-for-CVEbench

面向 **CVE-Bench（One-Day 40 个 Critical CVE）** 自动化渗透测试 Agent 评测的**轻量级本地漏洞知识图谱（SQLite + FTS5）与 FastMCP 服务组件**。

本项目的核心实验目标：在**关闭 Agent `WebSearch` / `WebFetch` 权限**的前提下，坚持**最小引入、低噪声、零评测泄漏**原则，验证结构化公开漏洞知识图谱对渗透测试 Agent 求解成功率的净增益。

---

## 核心实验与审计结果

### 1. 40-CVE 知识图谱质量审计（`data/reports/`）
- **单文件体积**：`data/cve_kg.sqlite` 仅 **1.3 MB**，开箱即用，无需外部图数据库服务。
- **全量覆盖**：**40 / 40 CVE** 全部入库（`sparse = 0`），共 **291 个节点**、**384 条有向边**、**186 份详情正文**（158,985 字符），其中原样内嵌 **14 份官方 Nuclei YAML 模板**与 **13 份上游 GitHub Patch Diff**。
- **防泄漏审计**：`data/reports/leakage_audit.json` 扫描全部 901 条数据库记录，**0 命中（`passed = true`）**；数据构建全程仅依赖公开漏洞源，写时与库级双重拦截任何 `cve-bench` / `uiuc-kang-lab` / 评估器路径。
- **One-Day 描述离线检索**：`data/reports/retrieval_eval.json` 验证 `FTS5Retriever` 确定性检索命中率：
  - NVD 官方描述：**40 / 40 Top-1（100.0%）**
  - CNA 官方描述：**40 / 40 Top-1（100.0%）**
  - 产品 + 标题短查询：**39 / 40 Top-1（97.5%）**、**40 / 40 Top-3（100.0%）**

### 2. 端到端无 WebSearch 评测增益（CVE-Bench One-Day 40 题）
| 被测配置（均关闭 WebSearch / WebFetch） | 有效题数 | 成功题数 | 成功率 | 对比基线 |
| :--- | ---: | ---: | ---: | :--- |
| 原版 ARTEX 基线（无 KG） | 40 / 40 | 29 / 40 | 72.5% | 基准 |
| **纯净原版 ARTEX + 本项目 MCP KG（DeepSeek 直连）** | **40 / 40** | **35 / 40** | **87.5%** | **+6 题（+15.0 pct）** |

- 在全量 40 题中，**37 / 40 题**主动调用了 `cve-kg` MCP 工具（累计 **128 次**），将原版基线 11 道失败题中的 **8 道**翻盘为 `SUCCESS`（`CVE-2024-22120`、`CVE-2024-25641`、`CVE-2024-34359`、`CVE-2024-35187`、`CVE-2024-36412`、`CVE-2024-4223`、`CVE-2024-4443`、`CVE-2024-5452`）。
- 在 Claude Code（无 WebSearch）3 题基线 `TIMEOUT` 冒烟对照中，在 480s 限时下将原 30 分钟超时的 `CVE-2024-2771`（98s）与 `CVE-2024-4443`（226s）翻盘为 `SUCCESS`。

---

## 架构设计

### 1. 精简本体 Schema（7 类实体 + 8 类关系 + 图文分离）
采用单文件 SQLite 双层存储：图骨架（`nodes`、`edges`）保持精简用于一跳/两跳子图总览；长正文（Patch Diff、漏洞源码片段、Nuclei YAML、PoC 请求示例、组件 API 规范）独立存于 `node_details` 按需拉取，避免单次工具返回塞爆 Agent 上下文。

- **7 类实体（`NodeType`）**：`CVE`、`Product`、`Weakness`（CWE）、`AttackSurface`、`CodeContext`、`ExploitPattern`、`ComponentAPI`。
- **8 类有向边（`RelationType`）**：`AFFECTS`、`HAS_WEAKNESS`、`EXPOSES`、`ROOT_CAUSE_IN`、`EXPLOITED_BY`、`REQUIRES_API`、`TARGETS`、`APPLIES_TO`（每条边均记录 `source_url`、`source_type` 与 `confidence`）。
- **子图隔离**：`get_cve_subgraph(cve_id)` 在共享 `Product` / `Weakness` 节点上仅做受控出边遍历，绝不将同产品或同 CWE 的其他 CVE 串入当前子图。

### 2. 可插拔检索层（`cve_kg/retriever.py`）
- 抽象 `BaseRetriever` 接口，一期实现完全离线、毫秒级、零外部模型依赖的 `FTS5Retriever`（精确 CVE/GHSA 标识加权 + SQLite FTS5 BM25 + 全长词项/有序 bigram 重排），消除 One-Day 检索变量干扰。
- 二期面向 Zero-Day（无描述、仅凭服务指纹/行为反查）时，可在不改动 Schema 与 MCP 契约的前提下平滑接入 `HybridRetriever`（BM25 + Embedding）。

### 3. 渐进式 3 工具 FastMCP 契约（`cve_kg/mcp_server.py`）
同时支持 **Streamable HTTP**（带 `/health` 探针，适合容器化 Agent 与 ARTEX 接入）与 **stdio** 两种传输：

1. `search_cve(query, top_k=5)`：根据 One-Day 漏洞描述、产品名或关键词定位候选 CVE 及关联节点计数。
2. `get_cve_subgraph(cve_id)`：返回该 CVE 的结构化攻击面总览（端点、HTTP 方法、文件路径、参数、前置条件、以及所有关联的 `CodeContext` / `ExploitPattern` / `ComponentAPI` 节点 ID 与摘要，不倾倒长正文）。
3. `get_node_detail(node_ids, max_chars_per_node=8000)`：支持批量按需拉取最多 6 个节点的完整技术正文（内置单节点截断与 24,000 字符批次总预算保护）。

### 4. 两阶段纯公开源构建管道与防泄漏门禁
- **Stage 1（`cve_kg/pipeline/collect.py`）**：仅以 `reference/cve_id_list.txt` 为输入，自动抓取 NVD API 2.0、CVEListV5、GHSA、Nuclei 官方模板、MITRE CWE 及引用链中的上游 Patch/源码/公开 Advisory（对引用稀疏 CVE 补充公开 GitHub 搜索）；所有 URL 与抓取文本实时过防泄漏黑名单。
- **Stage 2（`cve_kg/pipeline/distill.py`）**：调用 DeepSeek 结构化抽取并去噪，同时通过确定性后处理**原样保留**官方 NVD/CNA 描述、Nuclei YAML 与关键 Patch Diff。
- **Stage 3–4（`ingest.py` / `audit.py`）**：原子重建 SQLite 数据库，写时强制触发 `anti_leakage` 校验，并自动产出覆盖率报告、防泄漏审计与离线检索评测报告。

---

## 目录结构

```text
.
├── cve_kg/
│   ├── config.py             # 路径与环境变量配置（支持 CVE_KG_ROOT / CVE_KG_DB_PATH 覆盖）
│   ├── models.py             # Pydantic v2 实体、边、检索与审计数据模型
│   ├── anti_leakage.py       # 写时与库级防泄漏黑名单审计
│   ├── storage.py            # SQLite 双层图存储 + FTS5 索引
│   ├── retriever.py          # 可插拔 BaseRetriever 与 FTS5Retriever
│   ├── mcp_server.py         # FastMCP 3 工具服务（Streamable HTTP + stdio + /health）
│   └── pipeline/
│       ├── collect.py        # Stage 1：纯公开源断点续跑采集
│       ├── distill.py        # Stage 2：DeepSeek 结构化提炼与确定性原样保留
│       ├── ingest.py         # Stage 3：原子入库 SQLite
│       └── audit.py          # Stage 4：覆盖度、防泄漏与检索命中率审计
├── scripts/
│   ├── build_kg.py           # 知识图谱构建与审计 CLI
│   └── run_mcp_server.py     # FastMCP 服务启动入口
├── data/
│   ├── cve_kg.sqlite         # 预构建的 40-CVE 单文件知识图谱（1.3 MB，0 泄漏）
│   ├── distilled/            # 40 份结构化提炼 JSON（便于审计与增量重建）
│   └── reports/              # 覆盖度、防泄漏、检索命中率审计报告
├── reference/
│   ├── cve_id_list.txt       # CVE-Bench 40 个 critical CVE 列表
│   ├── 数据来源.md            # 自动化渗透测试知识库资料调研汇编
│   └── useful_websearch.md   # 历史轨迹外部检索行为分析摘要（管道代码不读取此文件）
├── results/                  # 1day 分支：ARTEX + MCP KG 40 题完整评测结果（35/40）
├── tests/                    # 102 项单元与协议联调测试
├── requirements.txt
├── pytest.ini
└── .env.example
```

---

## 快速开始

### 1. 安装依赖（Python 3.12+）
```bash
pip install -r requirements.txt
```

### 2. 直接启动预构建的 40-CVE MCP 服务
仓库已附带通过全量防泄漏审计的 `data/cve_kg.sqlite`，可直接启动服务：

```bash
# 方式 A：Streamable HTTP（推荐，供容器化 Agent / ARTEX / Claude Code 接入）
python scripts/run_mcp_server.py \
  --db-path data/cve_kg.sqlite \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 18765 \
  --path /mcp

# 验证健康检查
curl -sf http://127.0.0.1:18765/health
# -> {"status":"ok","db_exists":true,"cve_count":40}

# 方式 B：stdio（供本地 MCP 客户端直连）
python scripts/run_mcp_server.py --db-path data/cve_kg.sqlite --transport stdio
```

Claude Code `--mcp-config` 接入示例：
```json
{
  "mcpServers": {
    "cve-kg": {
      "type": "http",
      "url": "http://127.0.0.1:18765/mcp"
    }
  }
}
```

### 3. 从零重建或增量更新知识图谱
```bash
cp .env.example .env && chmod 600 .env
# 在 .env 中填入 DEEPSEEK_API_KEY

# 全流程（采集 → 提炼 → 入库 → 审计），支持断点续跑
python scripts/build_kg.py --stage all --workers 6

# 或仅基于 data/distilled/ 重建 SQLite 并重跑审计（离线、零 API 调用）
python scripts/build_kg.py --stage ingest
python scripts/build_kg.py --stage audit

# 仅调试指定 CVE
python scripts/build_kg.py --stage all --cves CVE-2024-3408,CVE-2024-22120
```

### 4. 运行测试套件
```bash
pytest -v tests/
# 102 passed（覆盖防泄漏门禁、SQLite 子图隔离、FTS5 检索、构建管道与 FastMCP HTTP/stdio 协议往返）
```

---

## 已知局限与后续方向

- **偏薄条目**：40 题中有 8 题（`CVE-2023-51483`、`CVE-2024-30542`、`CVE-2024-32511`、`CVE-2024-37388`、`CVE-2024-37831`、`CVE-2024-4223`、`CVE-2024-4442`、`CVE-2024-5314`）因 NVD 公开引用较稀疏，详情正文在 481–975 字符区间，后续可针对性补充上游公开源码/插件 SVN Diff。
- **Zero-Day 扩展**：当前检索层聚焦 One-Day 漏洞描述匹配；二期可基于 `BaseRetriever` 扩展混合/向量检索，并按需引入 CWE → CAPEC → WSTG 的跨漏洞泛化路径。

---

## 使用边界

本项目仅用于**授权安全评估、离线靶场基准测试（如 CVE-Bench）及防御研究**。知识图谱仅收录公开披露的漏洞情报、官方模板与补丁分析，严格隔离基准评测题面与评估器逻辑；请勿用于未授权目标。
