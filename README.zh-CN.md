[English](README.md) · **简体中文**

![Agent Security Gateway — 面向企业 AI Agent 的安全控制与治理平台](docs/images/banner.svg)

# Agent Security Gateway

### 面向企业 AI Agent 的安全控制与治理平台

**V1.1.0** · 面向 AI Agent、LLM、MCP、工具与数据的单节点安全控制与治理网关。

**作者：Lei Meng** · **邮箱：[evangel2022@163.com](mailto:evangel2022@163.com)** · **许可证：[Apache-2.0](LICENSE)**

> **它是什么：** 一个自托管的控制平面，位于 AI Agent 与模型、MCP 服务器和工具之间。它决定哪些操作被允许，把高风险动作暂停并交由人工审批，检查提示词与输出，并记录防篡改审计轨迹。
>
> **它不是什么：** 不是托管 SaaS，不是多节点高可用集群，也不宣称外部 Provider / 身份系统已通过认证。生产使用前请阅读[已知限制与验证状态](#已知限制与验证状态)。本地演示夹具均有明确标识，生产环境必须关闭。

## 为什么需要 Agent Security Gateway？

AI Agent 的价值在于"能行动"——调用模型、读取内部笔记、创建工单、导出数据；风险也正来自这里。V1.1.0 将企业实际痛点逐一映射到真实已实现的控制能力：

| 企业痛点 | V1.1.0 已实现的控制能力 |
|---|---|
| Agent 权限失控 | 服务端**策略引擎**默认拒绝（Default Deny），按 Agent / 模型 / 工具白名单、风险等级与数据分类条件评估；每个请求在执行前评估 |
| MCP 与工具引入未知风险 | 网关中介的 **MCP 工具平面**：工具发现、按工具 ID / 命名空间白名单、参数 Schema 校验、目标资源校验；未声明或不在白名单内的工具绝不执行 |
| Prompt Injection 直达模型或工具 | 确定性 + 启发式 Prompt Injection 检测与策略规则；被拦截请求不会调用上游模型或工具 |
| 敏感信息通过输入、输出或工具调用泄漏 | 凭据与 PII 检测、脱敏与输出阻断；敏感值在放行前替换或扣留，且不写入元数据审计 |
| 高风险操作缺少人工把关 | **检测（Detection）与执行（Enforcement）分离**；高风险工具调用暂停并绑定一次性人工审批，在远程调用前原子消费 |
| 缺少可信的完整审计 | SHA-256 哈希链审计，Request → Decision → Threat → Incident → Approval → Execution 全链路关联，数据库追加写触发器，封存归档批次与证据导出 |
| 企业身份治理不足 | 多管理员 **RBAC**（7 角色 / 38 权限）、TOTP **MFA**、**OIDC SSO**、CSRF/Origin 防护、会话撤销、策略 Maker-Checker 职责分离 |
| 生产运维能力不足 | 默认 **SQLite** 与 **PostgreSQL 16** 后端；TLS 反向代理与可信代理处理；在线/逻辑备份 + 受保护恢复；归档调度/告警；运维健康接口 |

以上所有能力均由运行中的 V1.1.0 网关**在服务端强制执行**。控制台只负责展示状态与提供安全操作，隐藏按钮从来不是安全边界。

## 产品界面展示

以下均为运行中的 V1.1.0 生产构建（`http://127.0.0.1:8787`）在本地合成演示数据下的真实截图；未使用设计稿、未编辑界面，截图中不含密钥、凭据或本机文件路径。来源与哈希见 [`docs/images/screenshot-manifest.json`](docs/images/screenshot-manifest.json)。

| Command Center — 安全态势、实时网关指标与策略覆盖 | Agent 档案 — 模型、MCP 服务器、工具与访问足迹 |
|---|---|
| ![Command Center](docs/images/console-overview.png) | ![Agent profile](docs/images/agent-profile.png) |

| Threat Detection — 观测信号与实际执行动作分离 | Approvals — 高风险工具调用的人工绑定审批 |
|---|---|
| ![Threat Detection](docs/images/threat-decisions.png) | ![Approvals](docs/images/approval-queue.png) |

| Policy Changes — Maker-Checker 与不可变版本 | Incident 调查 — 关联信号、分诊与证据导出 |
|---|---|
| ![Policy Changes](docs/images/policy-maker-checker.png) | ![Incident investigation](docs/images/incident-investigation.png) |

| Audit Archive & Retention — 哈希链校验、归档批次与封存 | MCP Registry — 网关中介的外部 MCP 服务器 |
|---|---|
| ![Audit Archive](docs/images/audit-integrity.png) | ![MCP Registry](docs/images/mcp-registry.png) |

更多界面：[SSO & MFA](docs/images/sso-mfa.png) · 完整清单见 [`docs/images/`](docs/images/)。

## 系统架构

![架构图](docs/images/architecture.svg)

网关是位于运维管理的 TLS 反向代理之后的**单 Node.js 进程**。它负责身份与访问、策略与检测、审批引擎、MCP 网关/客户端、Provider 适配器、输出检查、审计/事件证据以及持久化（SQLite 或 PostgreSQL 16）。外部 LLM Provider、远程 MCP 服务器与 OIDC 身份提供方通过 HTTP(S) 集成；可选的审计锚点与告警端点接收证据/告警。

深入阅读：[架构说明](docs/ARCHITECTURE.md)。

## 请求安全控制流程

![请求安全控制流程图](docs/images/request-security-flow.svg)

1. **身份认证**：校验 Agent API Key（管理端为会话 + CSRF）；应用限流、请求体大小上限与并发上限。
2. **安全评估**：服务端执行默认拒绝策略与检测层；安全依赖失败时返回错误，绝不隐式放行。
3. **执行决策**：在执行上游/工具调用前拦截；对敏感输出脱敏或阻断；对高风险工具暂停并进入**绑定审批**。
4. **安全执行**：MCP 工具先校验白名单 / Schema / 目标，再在调用真实 MCP 服务器前原子消费审批。Provider 与 MCP 调用有超时，且不会把失败自动重试伪装为成功。
5. **输出检查与审计**：检查输出后追加哈希链审计事件，关联决策、威胁、事件、审批与执行；归档批次可封存并可选外部锚定。

完整说明：[安全模型](docs/SECURITY.md) · [使用指南](docs/USAGE.md)。

## 核心功能

- **OpenAI 兼容网关** — `POST /v1/chat/completions`（JSON 与 SSE；SSE 采用安全缓冲，TTFB 等于完整生成 + 检查耗时）；显式模型→Provider 路由；禁用或不可用 Provider 直接 fail-closed。
- **MCP 工具平面** — `/mcp` Streamable HTTP；真实 MCP 客户端握手与工具发现；工具调用只能走网关；白名单、参数 Schema 与目标校验；审批消费与输出检查。
- **分层检测** — 确定性 + 启发式规则（Prompt Injection、工具滥用、权限过高、凭据暴露、PII/DLP、恶意 URL、不安全输出），以及可选模型辅助分类器（仅作加法层；启用且不可用时 fail-closed）。检测从来不是唯一阻断边界。
- **策略与审批** — 已发布策略版本不可变；动作支持 allow / deny / redact / approval；高风险工具强制审批；绑定且一次性消费的审批；策略变更采用 Maker-Checker（禁止自审批；super_admin 紧急发布路径显式记录审计）。
- **企业身份** — 7 个管理员角色 / 38 项权限，在 API 层强制执行；TOTP MFA（RFC 6238、恢复码、必需 MFA 策略）；OIDC SSO（PKCE、state、nonce、RS256/JWKS、issuer/audience/expiry 校验、JIT 角色与邮箱域名白名单）；会话撤销、锁定与 CSRF/Origin 防护。
- **审计与事件** — SHA-256 哈希链与扩展校验、数据库追加写触发器、保留策略预览与受保护清理（永不删除审计事件）、事件分诊（误报标记、合并、脱敏证据导出）、归档批次（manifest/HMAC）、可选外部锚点与告警 Webhook、归档连续性检查。
- **持久化与运维** — SQLite WAL（默认）或 PostgreSQL 16（`ASG_DB_BACKEND=postgres`）；迁移；事务语义一致的同步适配层；PG 追加写触发器；在线/逻辑备份、校验与受保护恢复；运维状态/配置检查/指标；限流与有界并发。
- **控制台** — 深色企业控制台，覆盖 Command Center、Threat Detection、Incidents、Activity & Audit Logs、Agent Inventory、Providers、MCP Registry、Policies、Policy Changes、Approvals、Admins & Roles、SSO & MFA、Detection Engine、Audit Archive、Operations & Health。桌面端与移动端均为质量检查范围。

## 技术栈

| 层级 | 技术 |
|---|---|
| 运行时 | Node.js 22+（实测 Node 26.13.0）、TypeScript、ESM |
| HTTP API | Express 5、Zod 校验、`jose`（OIDC/JWT）、`pg`（PostgreSQL） |
| 持久化 | 内置 `node:sqlite`（WAL）或 PostgreSQL 16；增量 SQL 迁移；追加写触发器 |
| 控制台 | React 19、Vite 7、React Router 7、Lucide 图标、Fontsource Inter + JetBrains Mono |
| 安全 | AES-256-GCM 凭据加密、scrypt 密码哈希、TOTP、CSRF Token、Origin 校验、滑动窗口限流 |
| 质量 | Vitest（295 项测试）、Playwright E2E（16 项）与视觉 QA、ESLint、TypeScript 严格检查、`npm audit` |

## 快速开始

### 环境要求

- **操作系统：** Windows、macOS 或 Linux；本交付在 Windows x64 上实测，运行时脚本基于 Node，不依赖特定 shell。
- **Node.js：** 22.5+，需内置 `node:sqlite`（实测：Node 26.13.0）与 npm 11+。
- **PostgreSQL（可选）：** PostgreSQL 16+（实测：`postgres:16-alpine` 中的 16.16）。Docker 仅用于示例容器，非必需。
- **浏览器：** 用于控制台与 Playwright 检查的现代 Chromium 浏览器。
- **本地演示不需要任何外部 AI / 身份账号。** 演示上游、本地 Notes MCP、OIDC Mock IdP 与 Mock 检测器均为测试夹具，不是生产服务。

### 方式 A — 使用公开源代码发布包

```powershell
# 1. 解压 agent-security-gateway-v1.1.0-public.zip，并在解压目录打开终端。
cd agent-security-gateway-v1.1.0-public

# 2. 按随包 package-lock.json 安装依赖，并构建控制台与服务端。
npm ci
npm run build

# 3. 生成本地 .env（随机密钥与随机管理员密码；不会覆盖已有 .env）。
npm run setup

# 4. 校验配置（绝不打印密钥值）。网关尚未启动时，可达性检查会显示为警告。
npm run config-check

# 5. 启动网关与已构建控制台：http://127.0.0.1:8787
npm run start
```

打开 `http://127.0.0.1:8787`，使用本地 `.env` 中的 `ASG_ADMIN_USERNAME` / `ASG_ADMIN_PASSWORD` 登录。V1.1.0 公开版本是**源代码发布包**（包含完整应用源码、测试、配置与 lockfile，以及公开文档/配图），不内置 `node_modules` 或 `dist`，因此首次运行必须先执行一次 `npm ci` 与 `npm run build`。方式 B 使用 Git 检出源码，检出后的步骤与方式 A 相同；如需运行自动化测试，可执行 `npm test`。

```powershell
# 在另一个终端、网关运行期间执行：通过真实 API 生成合成演示数据。
npm run seed:demo
# 演示操作员密码只写入 data/demo-credentials.json（本地、gitignored、不会随包发布）。
```

### 方式 B — 从源代码运行

```powershell
git clone https://github.com/evangel2022/Agent-Security-Gateway.git
cd Agent-Security-Gateway
npm ci                 # 安装运行时与开发/测试依赖
npm run build          # 构建前端控制台（dist/）与服务端（dist-server/）
npm run setup          # 若 .env 不存在则生成
npm run config-check
npm run start          # 或 npm run dev 启动 Vite 开发服务器 + API watcher
```

可选本地演示：网关运行后，在另一终端执行 `npm run seed:demo`。由 `setup` 生成的本地 `.env` 默认启用回环夹具（`ASG_ENABLE_MOCK_UPSTREAM`、`ASG_ENABLE_LOCAL_MCP`、`ASG_ENABLE_MOCK_IDP`、`ASG_ENABLE_MOCK_DETECTOR`）。**生产环境不要启用这些开关。**

### 停止

在网关终端按 `Ctrl+C`。`.env`、`data/`、`artifacts/` 仅保留在本地 —— 已被 gitignore 且不进入 Release。

## 部署方式

| 模式 | 适用场景 | 入口 |
|---|---|---|
| **SQLite 单节点** | 本地工作站、演示、小型单节点部署 | [部署指南 — SQLite](docs/DEPLOYMENT.md#sqlite-single-node) |
| **PostgreSQL 16** | 需要数据库服务、逻辑备份/恢复与更完整运维能力 | [PostgreSQL 指南](docs/POSTGRESQL.md) |
| **TLS / HTTPS 反向代理** | 任何非回环暴露场景 | [部署指南 — TLS](docs/DEPLOYMENT.md#tls--https-reverse-proxy)，以及 `deploy/nginx/asg.conf.example`、`deploy/Caddyfile.example` |
| **备份与恢复** | 升级前、策略变更前、日常计划任务 | [部署指南 — 备份与恢复](docs/DEPLOYMENT.md#backup--restore) |

**生产最低要求：** `ASG_ENV=production`；仅回环监听（`ASG_HOST=127.0.0.1`）；由可信反向代理在服务端终止 TLS；`ASG_PUBLIC_ORIGIN=https://your-host`；`ASG_TRUSTED_PROXIES=<代理 IP>`；强随机 `ASG_SESSION_SECRET`、`ASG_API_KEY_PEPPER`、`ASG_CREDENTIAL_KEY`（各 64 hex）与管理员密码（≥12 位）；关闭全部 Mock/本地夹具；配置真实上游与真实密钥。`ASG_HOST` 非回环会在配置检查中告警；请保持网关位于代理之后且不直接暴露。

```dotenv
# 生产配置示例 —— 替换所有占位值，切勿提交此文件。
ASG_ENV=production
ASG_HOST=127.0.0.1
ASG_PORT=8787
ASG_SERVE_STATIC=true
ASG_PUBLIC_ORIGIN=https://asg.example.com
ASG_TRUSTED_PROXIES=127.0.0.1
ASG_ADMIN_USERNAME=admin
ASG_ADMIN_PASSWORD=<strong-unique-password>
ASG_SESSION_SECRET=<64-hex-random>
ASG_API_KEY_PEPPER=<64-hex-random>
ASG_CREDENTIAL_KEY=<64-hex-random>
ASG_ENABLE_MOCK_UPSTREAM=false
ASG_ENABLE_LOCAL_MCP=false
ASG_ENABLE_MOCK_IDP=false
ASG_ENABLE_MOCK_DETECTOR=false
ASG_UPSTREAM_BASE_URL=https://api.your-provider.example/v1
ASG_UPSTREAM_API_KEY=<your-provider-key>
ASG_DB_BACKEND=sqlite
```

nginx/Caddy 模板已审核并随仓库提供；V1.1.0 自动化 TLS 测试使用真实的本地 Node HTTPS 反向代理。请在自有入口环境中验证模板，并确保代理**覆盖**客户端传入的 `X-Forwarded-For`，而不是信任它。

## 接入 Agent、模型与 MCP 工具

### 1. 创建 Agent API Key

在控制台进入 **Agent Inventory → Atlas Research Copilot（或你的 Agent）→ API Keys → Create key**。明文 Key 仅显示一次，服务端仅保存哈希。本地演示中 Atlas 的 ID 为 `agt-7f3a91`，模型为 `mdl-gpt52`。可在同一页面轮换/吊销 Key；所有操作均写入审计。

### 2. 调用 OpenAI 兼容网关

```bash
curl -sS http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer <AGENT_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"model":"mdl-gpt52","messages":[{"role":"user","content":"Give me a one-line status update."}]}'
```

被策略拦截的 Prompt 返回 HTTP `403` 与 `POLICY_BLOCKED` 错误，且不会到达模型。支持流式输出（`"stream":true`）；SSE 会先完成安全检查再释放。

### 3. 调用网关中介的 MCP 接口

```bash
curl -sS http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer <AGENT_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

`notes.create` 是高风险写工具。首次调用返回待审批错误，**不会**产生远程副作用。在 **Approvals** 中核对绑定的摘要/预览并批准后，使用**完全相同参数**加审批请求头重试：

```bash
curl -sS http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer <AGENT_API_KEY>" \
  -H "Content-Type: application/json" \
  -H "X-ASG-Approval-Id: <APPROVAL_ID>" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes.create","arguments":{"title":"Access review follow-up","body":"Prepared for Q1 access review.","targetResource":"notes://local"}}}'
```

审批绑定请求身份、工具、目标、参数摘要与策略版本，带过期时间，并在远程调用前恰好消费一次。重放返回 `APPROVAL_REPLAY`；参数或目标变更会被拒绝。详见[使用指南](docs/USAGE.md)、[API 参考](docs/API.md)、[MCP 集成](docs/MCP-INTEGRATION.md)。

## 策略、审批、Trace 与审计的使用

- **策略：** **Security Policies** 展示实时策略矩阵与版本。策略作者通过 **Policy Changes** 提交变更，由另一名符合条件的管理员批准。已发布版本不可变；自审批被拒绝；过期基础版本被拒绝；super_admin 直接发布是显式且审计的紧急路径。
- **审批：** **Approvals** 展示绑定的请求/Trace/工具/参数摘要/目标以及一次性审批队列。批准只记录决定——被暂停的 Agent 必须按原参数重试；审批本身不会执行工具。
- **Trace 与 Incident：** **Activity & Audit Logs**、**Threat Detection**、**Incidents** 关联请求、决策、威胁、审批与执行。打开事件可查看调查视图：误报标记、重复合并、备注与带 SHA-256 清单的脱敏证据导出。
- **审计完整性：** **Audit Archive & Retention** 校验链连续性、创建封存归档批次（manifest + HMAC）并可选外部锚定、执行不删除审计事件的受保护保留清理。可用 `ASG_AUDIT_ARCHIVE_INTERVAL_SECONDS` 定时归档；用 `GET /api/audit/archive-status` 监控；用 `POST /api/audit/archives/verify-continuity` 检查批次连续性；用 `ASG_AUDIT_ALERT_WEBHOOK_URL` 接收失败告警。

详见[使用指南](docs/USAGE.md)与[安全模型](docs/SECURITY.md)。

## 备份、恢复与升级

```powershell
# SQLite（默认）：运行期间创建/校验备份。
npm run backup
npm run verify-backup -- latest
# 停止网关后，显式确认恢复，并保留恢复前数据。
npm run restore-db -- latest --confirm --db .\data\asg.sqlite --port 8787

# PostgreSQL：带 SHA-256 manifest 的逻辑备份；恢复到独立目标库（或显式同库恢复）。
npm run pg:backup -- --out artifacts/pg-backups --json
npm run pg:backup -- --verify artifacts/pg-backups/<file>.pgbackup.json --json
npm run pg:restore -- artifacts/pg-backups/<file>.pgbackup.json --target-url "postgres://asg:<password>@127.0.0.1:55432/asg_restore" --confirm --json
```

升级在启动时应用增量迁移；升级前请先备份。不提供原地 schema 降级——回滚方式是在网关停止时恢复经过校验的备份。SQLite 仍是默认后端；把已有 SQLite 数据库迁移到 PostgreSQL 是单向操作：

```powershell
npm run migrate:sqlite-to-pg -- data/asg.sqlite --target-url "postgres://asg:<password>@127.0.0.1:55432/asg" --confirm --json
```

细节、恢复步骤与故障排查：[部署指南](docs/DEPLOYMENT.md)、[PostgreSQL 指南](docs/POSTGRESQL.md)。

## 已知限制与验证状态

V1.1.0 在本地与隔离回环服务上完成验证，并如实披露**未验证**范围：

| 范围 | 状态 |
|---|---|
| 核心网关、策略、MCP、审批、RBAC、MFA、审计、SQLite | 自动化测试验证（295 项测试、16 项 E2E） |
| PostgreSQL 16 后端 | 在隔离 PostgreSQL 16.16 容器验证：迁移、RBAC、MCP 审批流、事务回滚、并发、重启、备份恢复、SQLite→PG 迁移 |
| TLS 反向代理 | 使用真实本地 Node HTTPS 终结器完成端到端验证；nginx/Caddy 模板**未实际执行** |
| 真实外部 Provider | **未运行** —— 无授权凭据；0 次外部 AI 调用。已验证本地 OpenAI 兼容夹具 |
| 真实企业 OIDC IdP | **未测试** —— 已验证 Mock IdP 协议/生命周期/MFA 映射 |
| 第三方远程 MCP（TLS） | **未测试** —— 已验证隔离的本地真实 MCP 服务器 |
| 独立第三方审计锚点 | **未测试** —— 已验证本地锚点端点、失败告警与恢复；无独立信任根时不宣称抵抗主机管理员篡改 |
| 高可用 / 复制 / PITR | **未实现** —— 仅单节点；不宣称 HA |
| 真实磁盘耗尽 / 突然断电 | **未测试** —— ENOSPC 备份失败为受控模拟；PostgreSQL 容器停启已测试 |
| 检测准确率 | 81 条合成语料：44 TP / 2 FP / 10 FN / 25 TN（precision 95.65%，recall 81.48%，F1 88.00%）；不代表生产准确率 |
| 完整 V1.0 二进制回滚 | 未演练；回滚方式为从备份恢复（已演练 V1.1 SQLite 回滚与 PG 逻辑恢复） |

其他边界：远程 MCP 副作用无法回滚；若调用后审计持久化失败，响应会被扣留、不宣称成功，并标记为需对账。MFA 策略默认 `optional` 以兼容 V1.0；生产应启用 MFA 并选择必需策略。务必设置 `ASG_ENV=production`，切勿暴露演示夹具或明文 `.env` 密钥。完整内容：[安全模型](docs/SECURITY.md)、[PostgreSQL 限制](docs/POSTGRESQL.md#limitations)、[变更日志](CHANGELOG.md)。

## 文档

| 文档 | 内容 |
|---|---|
| [架构说明](docs/ARCHITECTURE.md) | 组件、信任边界、数据流、持久化与外部集成 |
| [部署指南](docs/DEPLOYMENT.md) | 环境要求、安装、SQLite/PostgreSQL/TLS 部署、备份恢复、升级与故障排查 |
| [PostgreSQL](docs/POSTGRESQL.md) | PostgreSQL Schema/适配器设计、环境变量、迁移、备份恢复与限制 |
| [使用指南](docs/USAGE.md) | 控制台操作：RBAC/MFA/OIDC、API Key、策略、审批、Trace、Incident、审计 |
| [API 参考](docs/API.md) | 管理端、网关与 MCP 接口、认证/CSRF、错误结构与示例流程 |
| [MCP 集成](docs/MCP-INTEGRATION.md) | MCP 协议流、工具 ID、审批、失败语义与测试 |
| [安全模型](docs/SECURITY.md) | 威胁模型、控制措施、密钥、fail-closed 行为与边界 |
| [变更日志](CHANGELOG.md) | V1.1.0 变更、修复与已知限制 |
| [贡献指南](CONTRIBUTING.md) | 本地开发、测试命令与贡献前检查 |
| [安全政策](SECURITY.md) | 漏洞负责任披露方式 |
| [第三方声明](THIRD-PARTY-NOTICES.md) | 生产依赖许可证清单 |
| [截图清单](docs/images/screenshot-manifest.json) | 公开图片来源与哈希 |

V1.1.0 公开发布的源代码包（`agent-security-gateway-v1.1.0-public.zip`）由本仓库当前公开 `main` 提交构建，并随附 `MANIFEST-1.1.0-PUBLIC.json`、`SHA256SUMS-1.1.0-PUBLIC.txt` 与 `PUBLIC-RELEASE-VERIFICATION.json`。发布产物单独分发，不纳入 Git；可直接从本仓库构建，或使用上述记录校验公开发布包。此前封存的历史发布包（含内部评审证据）仅由作者在本地保留，不属于公开仓库，也不在公开发布包内。

## 作者与联系方式

**作者：** Lei Meng
**邮箱：** [evangel2022@163.com](mailto:evangel2022@163.com)

安全问题请通过邮件报告，不要在公开 Issue 中披露漏洞细节——见 [SECURITY.md](SECURITY.md)。

## License

本项目采用 **Apache License, Version 2.0** 授权——见 [LICENSE](LICENSE)。Copyright 2026 Lei Meng。

第三方依赖、字体与图标仍遵循各自许可证，**不**因本项目的 Apache-2.0 授权而被重新许可——见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) 与 [NOTICE](NOTICE)。本项目不宣称任何第三方认证或合规批准。
