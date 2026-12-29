# BaaRai → RuoJi6 精选移植包

基线：RuoJi6/ARTEX v0.3.44（`8f7e6fa`）+ BaaRai/ARTEX main `86a0b018`
（2026-12-29）。两边同为 AGPL-3.0，移植文件保留出处标注。

## 移植了什么

### Skills（14 个，`skills/` 下新增）

api-security、ai-app-security、codeaudit、cloud-k8s-audit、ad-network-audit、
binary-security-review、patch-diff、nuclei-scan、bbot-recon、finding-evidence、
third-party-code-review、electron-fuses、greybox-source、homoglyph。

- 默认可见性在 `db/db.go` 的 `builtinSkillVisibility` 里绑定
  （pentest/worker；finding-evidence 另加 planner/mainagent），
  否则文件装了 agent 也看不见。已有数据库靠 insert-if-absent 补种，
  用户手动关掉的不会被复活。
- RuoJi6 没有的工具已在各 SKILL.md 顶部加适配说明并给出替代做法：
  `ingest_scan_output` / `ingest_bbot` / `ingest_source_surface` /
  `record_coverage` / `diff_identity` / `dnslog` / `ghidra_*` / `cve_lookup`
  均不存在，改为本地汇总 + `record_fact`、双会话手动 diff 等。
- 顺带修了原有 `skills/scopesentry/SKILL.md` 的 frontmatter
  （`## name:` 不是合法 YAML，skill 名解析不到）。

### 沙箱工具（`Dockerfile.sandbox`）

新增 pd-tools stage：nuclei v3.11.1、httpx v1.12.0、subfinder v2.17.0、
katana v1.8.0，版本与 sha256 沿用 BaaRai 的 pin，构建时校验；
nuclei 模板 v10.5.1 烤进 `/opt/nuclei-templates`
（`NUCLEI_TEMPLATES_DIR` 已设），避免首次运行联网 clone。
bbot 未烤进镜像（venv + 60 包 lockfile + install-all-deps 太重），
bbot-recon skill 里已写明缺失时用 subfinder/httpx/katana 兜底。

### MCP stdio 桥（`cmd/artex-mcp-server`）

从 BaaRai 移植并按 RuoJi6 接口裁剪，见 `docs/MCP_SERVER.md`：
去掉 turbo/task_mode/coverage_profile（RuoJi6 建任务接口没有，
审批仍在 Web UI）、去掉 `artex_get_task_egress`（无此接口）、
frontier 改读 `/api/tasks/{id}/coverage-graph`。
错误脱敏在桥内本地实现（RuoJi6 的 `config.Redact` 只遮裸 DSN 密码，
挡不住回显的错误体）。

## 没移植的

- android-device / android-surface：依赖 BaaRai 的 android_apk 工作流代码。
- ghidra：依赖 Ghidra sidecar 服务与 `ghidra_*` 工具。
- rea / gsc-sast：依赖外部 MCP 服务。
- edr-bypass-re：绕过导向，未移植。
- BaaRai 的容器化 stdio MCP（每任务一个 MCP 容器）、MCP 懒加载、
  REA MCP 镜像：属运行时架构改造，不在本包范围。RuoJi6 原有 MCP
  客户端（HTTP/SSE/stdio）与 MCP server 端点保持不变。

## 验证

- `go vet ./cmd/artex-mcp-server/`、`go test ./cmd/artex-mcp-server/` 通过。
- 桥编译后 stdio 冒烟：initialize + tools/list 返回 13 个工具。
- 17 个 skill 的 frontmatter 全部可解析（name+description 齐全）。
- electron-fuses（23 个）与 homoglyph（5 个）脚本自带测试通过；
  greybox-source 提取脚本 `--help` 正常。
- 未验证：Docker 镜像构建（本机无 Docker）、整站启动后 skill 实际
  被 agent 调用、nuclei 模板烤制耗时。部署前请先
  `docker build -f Dockerfile.sandbox -t ruoji6/artex-sandbox:latest .`
  并在隔离环境试跑一个授权目标。
