# AI Shield Pro — 修改文件包（MANIFEST）

本压缩包只包含这次代码审查与修复过程中改动/新增的源文件，以及用于预览的前端构建产物；解压后按仓库根目录结构覆盖即可（保留原目录结构）。
**不包含** `backend/model.pkl`、`frontend/node_modules`、`backend/` 的运行数据（uploads、quarantine、*.db）以及任何真实 `.env` 密钥文件。

## 1. 根目录 / 预览壳

| 文件 | 说明 |
| --- | --- |
| `README.md` | 重写：修复乱码，更正 API 表、环境变量、WS 子协议鉴权、乐观锁、`not_analyzed`、Redis 限流，新增“可视化预览（仅 mock 后端）”一节 |
| `.env.example` | 补充 `ADMIN_USERNAME` / `ADMIN_PASSWORD_HASH` / `RATE_LIMIT_STORAGE_URI` 等配置说明 |
| `.gitignore` | 增加 `uploads/`、`quarantine/` 等忽略项 |
| `docker-compose.yml` | 补充 `DATABASE_URL`；限流存储改为 Compose 里的 Redis；4 个 Worker 的配置 |
| `wrangler.jsonc` | **新增，仅预览用**：Freecode Worker 预览壳配置，托管 `frontend/dist` |
| `preview/worker.js` | **新增，仅预览用**：mock `/api/*`、`/ws/monitor` 与 `?e2e=` 驱动脚本（不是生产后端，不做真实检测，延迟为 `setTimeout` 模拟） |

## 2. 后端（FastAPI）

P0 修复：
- `core/config.py`：补全配置字段（`MAX_FILE_SIZE`、`UPLOAD_DIR`、`QUARANTINE_DIR`、`MODEL_PATH`、`MODEL_EXPECTED_HASH`、`ADMIN_*`、`RATE_LIMIT_STORAGE_URI` 等）
- `requirements.txt`：补全依赖（`sqlalchemy[asyncio]`、`redis`、`aiosqlite` 等）
- `alembic/env.py`、`alembic/versions/e7dcd076a420_init_async_schema.py`：迁移改用 `settings.DATABASE_URL`，创建 `threats` 表并包含 `version` 列
- `main.py`：挂载 CORS、限流、路由
- `routers/auth.py`：校验 `ADMIN_USERNAME` / `ADMIN_PASSWORD_HASH`（bcrypt，默认 admin/admin123）并限流

P1/P2 修复：
- `core/limiter.py`：按 `RATE_LIMIT_STORAGE_URI` 创建限流存储（本机 `memory://`，Compose 用 Redis）
- `routers/upload.py`：非 PE 文件返回 `not_analyzed`；检出威胁时保留样本、写入 `created_at`、提交后通过 WS 广播 `scan_complete`（含 `version`）
- `routers/lifecycle.py`：补 `import asyncio`、创建目录；四个操作支持 `?version=` 乐观锁，冲突返回 409，版本递增
- `routers/threats.py`：分页查询与计数改用 COUNT；列表返回 `version`
- `routers/reports.py`：导出包含 `version`
- `routers/websocket.py`：改用 `Sec-WebSocket-Protocol: bearer.<JWT>` 鉴权并回显子协议，移除查询参数令牌
- `models/threat.py`、`schemas/threat.py`：增加 `version` 字段

随包附带（P0 相关，可能未改动，便于直接覆盖）：
- `core/auth.py`、`core/database.py`

已删除（不在包内）：
- `backend/Dockerfile.txt`

## 3. 前端（React 19 + Vite 8 + Tailwind CSS v4）

P0 修复：
- `package.json`、`package-lock.json`、`vite.config.ts`、`tsconfig.json`、`tsconfig.app.json`、`src/index.css`：接入 Tailwind CSS v4、路径别名
- `src/main.tsx`、`src/components/login.tsx`（新增）、`src/components/auth-gate.tsx`（新增）：登录页与鉴权门控
- `src/App.tsx`、`src/lib/api.ts`：接入登录、鉴权、上传、威胁操作

P1/P2 修复与体验增强：
- `src/App.tsx`：去掉伪造的进度定时器和伪造耗时；扫描卡片改为三阶段（上传中 0–90% → 分析中 90% → 扫描完成，用时 X.X 秒，`performance.now()` 实测）；非 PE 文件用蓝色 info 提示；批量操作失败项对应真实威胁 id；WS 实时防护逻辑清理；`onProgress` 支持从“分析中”自动纠正回“上传中”
- `src/lib/api.ts`：`scanUpload` 支持 `onProgress` / `onUploaded`；800ms 无上传事件兜底进入“分析中”（某些代理/运行环境不派发 `xhr.upload` 事件）；WS 改用 `Sec-WebSocket-Protocol: bearer.<JWT>`；所有威胁操作带 `version`；生产构建未设置 `VITE_API_URL` / `VITE_WS_URL` 时默认同源
- `src/lib/utils.ts`：只重新导出 `api.ts` 的实现，删除重复的 `formatApiError`
- `README.md`：从 Vite 模板改为真实前端说明

随包附带（可能未改动）：
- `src/components/error-boundary.tsx`

已删除（不在包内）：
- `frontend/src/App.css`、`frontend/src/assets/`（react.svg、vite.svg、hero.png）

## 4. 前端构建产物（`frontend/dist/`，可重新生成）

- `frontend/dist/` 是当前源码执行 `npm run build` 的产物，便于直接配合预览壳使用。
- `dist/index.html`：干净入口（`/` 正常登录页）。
- `dist/app.html`：同一份构建另加 `<script src="/__preview_driver.js"></script>`，作为 `/app?e2e=…` 验证入口（见 README“可视化预览”）。
- 重新构建后需按 README 的预览步骤重新生成 `app.html` 并复制出 `index.html`。

## 5. 验证状态（如实说明）

- 后端 20 项流程检查通过（SQLite + 内存限流；`redis://` 仅验证可构造 `RedisStorage`，未连真实 Redis）。
- 前端 `npm run build`、`npm run lint` 通过。
- 浏览器预览实测：上传中 / 分析中 / 扫描完成三阶段、`slow-bad.exe` 3.3–3.4 秒、`safe.exe` 1.4–1.6 秒、`invoice.pdf` 1.6 秒、威胁自动隔离、非 PE 提示。
- **未验证**：真实 FastAPI + 模型推理耗时（预览里是 mock 延迟）、上传百分比 0→90 的真实增长（预览环境不派发上传事件且请求体约 100KB 上限）、浏览器端真实 WebSocket（预览用桩）、Docker Compose + 真实 PostgreSQL/Redis、真实恶意样本检测。
