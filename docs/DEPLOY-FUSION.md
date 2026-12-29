# 融合版部署说明（dududuK/ARTEX）

本 fork 在上游 RuoJi6/ARTEX 之上叠加了融合改动（BaaRai 精选 skills + MCP stdio 桥、
Shannon/Strix 方法论 skills、PentAGI reflector 写回纠偏、Claude-BugHunter hunt skills、
finding 自动独立复核 + 设置开关、确定性 verify_* 工具，详见 `docs/FUSION-SOURCES.md`）。

**关键前提**：`docker-compose.yml` 默认拉上游镜像 `ruoji6/artex:latest`，
不含任何融合改动。部署融合版必须自己构建三个镜像，并用 `.env` 指向自建镜像。

## 前置条件

- Docker + Docker Compose
- Go 1.26（构建主二进制；gateway 镜像在 Docker 内编译，不需要本地 Go）
- Node.js + npm（构建前端静态产物）
- 仅在自有或书面授权的隔离环境部署；控制台不要暴露公网

## 1. 构建主镜像

主镜像不在 Docker 内编译，需要先准备预编译二进制（与 Dockerfile 注释一致）：

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && cp -r web/out server/webui/dist
mkdir -p dist/amd64
CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
docker build -t dududuK/artex:fusion .
```

arm64 机器把 `amd64` 换成 `arm64`（`dist/arm64/artex`）。

## 2. 构建沙箱镜像

含渗透工具链与 pd-tools（nuclei/httpx/subfinder/katana，版本与 sha256 已 pin，
构建时校验，模板烤进 `/opt/nuclei-templates`）：

```bash
docker build -f Dockerfile.sandbox -t dududuK/artex-sandbox:fusion .
```

## 3. 构建网关镜像

```bash
docker build -f Dockerfile.gateway -t dududuK/artex-gateway:fusion .
```

## 4. 配置 .env 并启动

```bash
cp .env.example .env
```

编辑 `.env`，至少改这几项（其余按 .env.example 注释填，含网关 token 等）：

```ini
ARTEX_IMAGE=dududuK/artex
ARTEX_TAG=fusion
ARTEX_GATEWAY_IMAGE=dududuK/artex-gateway
ARTEX_SANDBOX_IMAGE=dududuK/artex-sandbox:fusion
```

注意 `ARTEX_SANDBOX_IMAGE` 是完整镜像名（含 tag），与另外两个
「镜像名 + ARTEX_TAG」的写法不同，别写错。

```bash
docker compose up -d
docker compose ps
docker compose logs -f artex
```

## 5. 部署后验证清单

1. 控制台能打开，37 个 skills 正常加载（设置/Agent 管理里可见性绑定正确）
2. 沙箱任务里 `nuclei -version`、`httpx -version`、`subfinder -version`、
   `katana -version` 可用，`NUCLEI_TEMPLATES_DIR` 指向的模板存在
3. 系统设置 → Agent 行为 →「漏洞上报后自动独立复核」开关可拨动；
   开启前先在 Agent 管理启用 retester 并绑定复测工具，
   然后上报一个测试 finding，确认自动复核触发且 verdict 回写
   （注意：verdict=fixed 会自动把处置状态改「已修复」）
4. worker 调用 verify_* 工具后，请求在流量页留痕、可 bind_finding_traffic，
   intercept 规则能拦到 verify_*（存量部署若保存过 `intercept_enabled_tools`
   设置，需手动把 5 个 verify_* 加入）
5. worker 零写回结束时日志出现 `[reflector]` 纠偏记录

## 6. 更新融合版

```bash
git pull
# 重复第 1–3 步重新构建镜像（tag 可换新版本号）
docker compose up -d
```

同步上游 RuoJi6 更新：`git fetch upstream && git merge upstream/main`，
冲突大概率在 `db/db.go`、`Dockerfile.sandbox`、skills 目录，解完重新构建。

## 附：MCP stdio 桥

`cmd/artex-mcp-server` 不在镜像内，是给外部 MCP 客户端用的独立桥：

```bash
go build -o artex-mcp-server ./cmd/artex-mcp-server
```

配置与工具清单见 `docs/MCP_SERVER.md`。
