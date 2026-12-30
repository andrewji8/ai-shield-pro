# AI Shield Pro

[![License](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-%E2%89%A50.115-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-19-61dafb.svg)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-8-646cff.svg)](https://vite.dev/)
[![Docker](https://img.shields.io/badge/Docker-Multi--stage-blue.svg)](https://www.docker.com/)

AI Shield Pro 是一套 AI 驱动的恶意软件检测与威胁管理系统：后端对上传的 Windows PE 文件提取特征，用随机森林模型做恶意/良性判定；前端提供文件扫描、威胁列表、隔离/恢复/清除/永久删除、实时 WebSocket 通知和 PDF 审计报告导出。

> English summary: AI Shield Pro is a web-based malware triage tool. A FastAPI backend extracts PE features and classifies uploads with a scikit-learn RandomForest model, stores threats in SQL (SQLite by default, PostgreSQL via Docker Compose), pushes scan results over WebSocket and lets a React dashboard quarantine, restore, delete or report on them.

## 功能特性

- **PE 文件 AI 检测**：上传文件大小上限 50MB；`.exe` / `.dll` 等 PE 文件会提取 15 维特征（节区熵、导入表、TLS、签名目录等）交给模型判定，置信度 > 60% 记为威胁。
  - 说明：非 PE 文件（如 `.txt`、`.pdf`、`.docx`、压缩包等）目前**不做 ML 分析**，接口返回 `not_analyzed`，前端提示“未进行 AI 恶意代码分析”，不会显示为“安全”。
- **威胁生命周期管理**：隔离（文件移动到隔离目录并重命名为 `*.quarantined`）、恢复、清除、永久删除；各操作带乐观锁校验（客户端回传记录 `version`，不一致返回 `409`）。
- **实时通知**：扫描出威胁后，后端通过 `/ws/monitor` 向当前用户推送 `scan_complete` 事件（含 `threat_id`、`version` 等），前端可自动隔离并更新列表。WS 鉴权通过 `Sec-WebSocket-Protocol: bearer.<JWT>` 子协议传递，不把令牌放进 URL。
- **PDF 审计报告**：前端调用 `/api/reports/export` 后用 jsPDF + jspdf-autotable 生成报告。
- **登录鉴权**：JWT（HS256）+ bcrypt 密码哈希校验，登录接口带限流；账号通过环境变量配置。
- **模型完整性校验**：启动时校验 `backend/model.pkl` 的 SHA256（`MODEL_EXPECTED_HASH`），不匹配则拒绝启动。

## 技术栈

| 层 | 技术 |
| --- | --- |
| 后端 | Python 3.11、FastAPI（≥0.115）、SQLAlchemy 2.0 异步 + aiosqlite / asyncpg、Alembic、SlowAPI、python-jose、passlib(bcrypt)、scikit-learn（RandomForest）、joblib、pefile |
| 前端 | React 19、TypeScript 6、Vite 8、Tailwind CSS v4（`@tailwindcss/vite`）、Radix UI、Axios、jsPDF + jspdf-autotable |
| 部署 | Docker 多阶段构建（非 root 用户）、Docker Compose、Gunicorn + Uvicorn Worker |

## 快速开始

### 方式一：Docker Compose（含 PostgreSQL 16）

```bash
cp .env.example .env
# 按需修改 .env 中的 JWT_SECRET_KEY、ADMIN_PASSWORD_HASH 等
docker compose up -d --build
```

- 容器启动时会先执行 `alembic upgrade head` 建表，再以 4 个 Gunicorn Worker 启动 API。
- Compose 会通过 `COMPOSE_DATABASE_URL`（默认 `postgresql+asyncpg://shield_user:shield_password@postgres:5432/shield_db`）覆盖 `DATABASE_URL`，把 API 指向 compose 内的 `postgres` 服务。
- Compose 会把 `RATE_LIMIT_STORAGE_URI` 设为 `redis://redis:6379/0`，让 4 个 Gunicorn Worker 共享慢速接口的限流计数；本机直接运行时默认使用 `memory://`（单进程内存计数）。
- Swagger UI：<http://localhost:8000/docs>

### 方式二：本机开发

后端（默认使用 SQLite 文件 `backend/shield.db`，无需额外服务）：

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m alembic upgrade head
uvicorn main:app --reload --port 8000
```

前端：

```bash
cd frontend
npm install
npm run dev
```

前端默认请求 `http://127.0.0.1:8000` 和 `ws://127.0.0.1:8000`，可通过 `VITE_API_URL`、`VITE_WS_URL` 覆盖。

### 默认登录账号（仅限本地开发）

- 用户名：`admin`
- 密码：`admin123`

对应 `.env.example` / 默认配置中的 bcrypt 哈希。**部署前请生成新的哈希并替换 `ADMIN_PASSWORD_HASH`：**

```bash
python -c "from passlib.context import CryptContext; print(CryptContext(schemes=['bcrypt']).hash('你的新密码'))"
```

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite+aiosqlite:///./shield.db` | 异步数据库地址；PostgreSQL 用 `postgresql+asyncpg://...` |
| `JWT_SECRET_KEY` | 开发用默认值 | **生产必须替换**为随机长字符串 |
| `JWT_ALGORITHM` | `HS256` | JWT 算法 |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | 访问令牌有效期 |
| `ADMIN_USERNAME` | `admin` | 登录用户名 |
| `ADMIN_PASSWORD_HASH` | `admin123` 的 bcrypt 哈希 | 登录密码哈希（带 `$`，在 `.env` 中无需加引号） |
| `CORS_ORIGINS` | `http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173` | 允许跨域的前端来源，逗号分隔 |
| `MAX_FILE_SIZE` | `52428800` | 单文件上传上限（字节） |
| `UPLOAD_DIR` | `./uploads` | 已检出威胁的样本暂存目录 |
| `QUARANTINE_DIR` | `./quarantine` | 隔离目录 |
| `RATE_LIMIT_PER_MINUTE` | `10` | 上传/隔离等接口每分钟限流次数 |
| `RATE_LIMIT_STORAGE_URI` | `memory://` | 限流计数存储；Compose 中默认为 `redis://redis:6379/0`，多实例部署请使用 Redis |
| `MODEL_PATH` | `backend/model.pkl` | 模型文件路径 |
| `MODEL_EXPECTED_HASH` | 内置校验值 | 模型文件 SHA256，不匹配则启动失败 |
| `DEBUG` | `false` | 开启后输出 SQL 日志 |

## API 一览

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| POST | `/api/auth/login` | 否 | 表单登录（`username` / `password`），返回 JWT |
| POST | `/api/scan/upload` | 是 | 上传文件扫描，返回 `safe`、`threat_detected` 或 `not_analyzed`（非 PE） |
| GET | `/api/threats?limit=&offset=` | 是 | 分页威胁列表（按创建时间倒序，含 `version`） |
| POST | `/api/threats/{id}/quarantine?version=` | 是 | 隔离威胁（`version` 可选，传入则做乐观锁校验） |
| POST | `/api/threats/{id}/restore?version=` | 是 | 恢复已隔离的威胁 |
| POST | `/api/threats/{id}/clean?version=` | 是 | 标记为已清除（不删除样本文件） |
| POST | `/api/threats/{id}/permanently_delete?version=` | 是 | 删除样本文件并标记为已清除 |
| GET | `/api/reports/export` | 是 | 导出威胁汇总 JSON（前端转为 PDF） |
| WS | `/ws/monitor` | 是 | 实时事件推送；握手时带 `Sec-WebSocket-Protocol: bearer.<JWT>`，支持 `ping`/`pong` 心跳 |

## 项目结构

```
backend/
  main.py              # FastAPI 入口、CORS、限流、路由注册
  ml_engine.py         # PE 特征提取与模型推理
  model.pkl            # 随机森林模型
  core/                # 配置、数据库、JWT 鉴权、限流器
  models/ schemas/     # ORM 模型与 Pydantic 模型
  routers/             # auth / upload / threats / lifecycle / reports / websocket
  alembic/             # 数据库迁移
frontend/
  src/App.tsx          # 仪表盘（扫描、威胁列表、批量操作、PDF 导出）
  src/components/      # 登录页、鉴权门控、UI 基础组件
  src/lib/api.ts       # Axios 实例、接口封装、错误信息提取
docker-compose.yml
.env.example
```

## 可视化预览（仅 mock 后端）

仓库根目录的 `wrangler.jsonc` + `preview/worker.js` 是一个**只用于预览/浏览器端验证**的 Worker 壳：它托管前端真实构建产物 `frontend/dist`，并用 mock 应答 `/api/*`、`/ws/monitor`。它不运行 Python 后端，也不做真实恶意软件检测（按文件名演示：`.exe/.dll/.sys` 才分析，文件名含 `bad|malware|virus|trojan` 判为威胁），分析耗时由 `setTimeout` 模拟（默认 1.4 秒，文件名含 `slow` 时 3.2 秒）。

```bash
cd frontend && npm run build && cd ..
# 预览入口：/ 用干净的 index.html；/app 用注入了驱动脚本的 app.html
cd frontend/dist && mv index.html app.html && cp app.html index.html \
  && sed -i 's#</body>#  <script src="/__preview_driver.js"></script>\n  </body>#' app.html && cd ../..
```

- `/`：正常的登录页（预览账号 `admin` / `admin123`）。
- `/app?e2e=scan&file=<文件名>&mb=<文件大小MB>`：仅验证用。驱动脚本写入预览 token，并用合成的 `File` 触发页面真实的 `handleFileUpload` / `performScan`；可选参数：`delay=<毫秒>`（延迟选择文件，便于抓短暂的上传中阶段）、`probe=1`（左下角显示请求与三阶段时间线探针）。
- 预览环境实测：浏览器不派发 `xhr.upload` 的 `progress/load` 事件（因此“上传中”百分比不会增长，`api.ts` 有 800ms 兜底进入“分析中”），预览通道还会丢弃约 100KB 以上的请求体（`mb` 请用 `0.09` 以内）。
- 预览中用最小 WebSocket 桩代替真实连接；真实 WS 鉴权与推送以后端测试为准。
- 生产构建在未设置 `VITE_API_URL` / `VITE_WS_URL` 时默认同源请求，因此前端与 FastAPI 放在同一域名（或反向代理）下即可直接工作。

## 安全提示

- 切勿把 `.env` 提交到 Git；仓库已在 `.gitignore` 中忽略它。
- 部署前务必修改 `JWT_SECRET_KEY`、`ADMIN_PASSWORD_HASH`，以及 Compose 中 PostgreSQL 的默认账号密码。
- `uploads/`、`quarantine/` 目录建议限制访问权限；隔离样本具有潜在危险性，请勿在宿主机上直接运行。
- WebSocket 的 JWT 放在 `Sec-WebSocket-Protocol` 子协议中，不会被 URL 访问日志记录，但令牌本身仍有较长有效期（默认 60 分钟），高安全场景可进一步改为短期一次性票据。
- 限流计数默认在单进程内存里；多 Worker / 多实例部署（含 Compose）请保持 `RATE_LIMIT_STORAGE_URI` 指向共享 Redis，否则各进程独立计数。

## 许可证

本项目采用 **MIT + No Capture License (MITNC-1.1)**（源码可用，非 OSI 开源许可），详见 [LICENSE](LICENSE)。
