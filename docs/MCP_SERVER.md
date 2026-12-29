# ARTEX MCP Stdio Server (`artex-mcp-server`)

Transplanted from BaaRai/ARTEX (AGPL-3.0) and adapted to the RuoJi6 API.

`cmd/artex-mcp-server` exposes a running ARTEX instance over the Model Context
Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients and IDEs
can inspect companies, tasks, coverage, findings and reports, or start tasks
and finding retests via ARTEX's authenticated HTTP API.

## Build

```bash
go build -trimpath -o artex-mcp-server ./cmd/artex-mcp-server
```

## Configuration

| Environment variable | Required | Description |
| --- | --- | --- |
| `ARTEX_URL` | Yes | Base `http://` or `https://` URL of the ARTEX server (for example `http://127.0.0.1:8787`). Credentials embedded in the URL are rejected. |
| `ARTEX_TOKEN` | Recommended | Operator Bearer token sent in `Authorization: Bearer <token>`. Never logged or echoed in errors. |

## Security boundaries

- **No approval-decision tools and no auto-approval switch**: this bridge
  does not expose target-gate or command-intercept decision endpoints, and
  the RuoJi6 task API has no turbo mode — approvals stay pending for an
  operator in the Web UI.
- **No redirect following**: HTTP redirects are refused so the Bearer token
  cannot leak to another origin.
- **Strict argument validation**: IDs must be positive integers; object
  arguments enforce exact field names without duplicates and reject unknown
  arguments before any request is sent.
- **Bounded payloads**: JSON-RPC input lines are capped at 1 MiB and HTTP
  responses at 512 KiB.
- **Error redaction**: the token, URL userinfo passwords, `password=`-style
  keyword secrets and `Bearer ...` strings are masked in error text.

## Available tools

- Read-only: `artex_health`, `artex_list_companies`, `artex_list_tasks`
  (optional `company_id` filter), `artex_get_task`, `artex_list_findings`,
  `artex_get_task_coverage`, `artex_get_task_frontier` (reads
  `GET /api/tasks/{id}/coverage-graph` in this build), `artex_get_task_report`,
  `artex_list_finding_retests`, `artex_list_active_retests`
- Operator actions: `artex_create_task` (optional `company_ids`, at most 32
  unique IDs), `artex_start_finding_retest`, `artex_set_finding_status`

Differences from the BaaRai original: no `turbo` / `task_mode` /
`coverage_profile` on `artex_create_task`, and no `artex_get_task_egress`
tool — the RuoJi6 API has none of those.
