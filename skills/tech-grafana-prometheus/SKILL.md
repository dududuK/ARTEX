---
name: tech-grafana-prometheus
description: "Invoke when observability services are identified (Grafana :3000, Prometheus :9090, Alertmanager :9093, exporters/Loki/Tempo/Jaeger): anonymous/default-cred access, data-source proxy SSRF into internal network and cloud metadata, backend credential harvesting, Prometheus config/target inventory leakage, known-CVE version matching, alert silencing. Owns the observability-pivot check surface; generic SSRF proof stays with whitebox-exploit-ssrf."
---

> Distilled from usestrix/strix
> `skills/technologies/grafana_prometheus.md` (Apache-2.0), rewritten
> for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer,
> or target-safety rules. Credential use and metadata access only
> where the engagement scope explicitly permits pivoting.

# Grafana / Prometheus check surface

Observability stacks are pivot engines, not endpoints: Grafana holds
backend credentials and proxies server-side requests; Prometheus and
Alertmanager ship unauthenticated and inventory the internal network.
The exposed dashboard is never the finding — the pivot is.

## Division of labor

- **`whitebox-exploit-ssrf`** owns SSRF proof standards;
  **`cloud-k8s-audit`** owns cloud/cluster posture once credentials
  or topology are recovered.
- **`nuclei-scan`** covers template triage (`grafana-*`,
  `prometheus-*`); this skill owns manual pivot chaining and
  version-to-CVE reasoning.
- **This skill** owns fingerprinting, auth posture, and turning
  exposure into demonstrated impact.

## Fingerprint

- Grafana: `/api/health` (version + commit), `/api/frontend/settings`
  (auth modes, datasource types), `/login` footer version. Default
  `:3000`.
- Prometheus: `/api/v1/status/buildinfo`, `/graph`. Default `:9090`.
- Alertmanager: `/api/v2/status`. Default `:9093`.
- Adjacent: node_exporter `:9100`, Pushgateway `:9091`, Loki `:3100`,
  Tempo/Jaeger `:16686`, cAdvisor/kubelet, kube-state-metrics,
  Thanos/Cortex/Mimir. `/metrics` with `node`/`go_*` series = exporter.
- Version first, always: it decides which CVEs are even candidates.

## Dangerous defaults and configuration traps

- **No auth by design** on Prometheus/Alertmanager; reachability
  itself is exposure, payoff is inventory + credentials + pivot.
- **Grafana anonymous access** (`auth.anonymous`), open sign-up,
  guest/viewer roles with more reach than intended; default
  `admin:admin` surviving the skippable first-login change prompt;
  leaked API keys / service-account tokens in bundles, git, CI logs.
- **Data-source proxy SSRF**: Grafana OSS ships a no-op URL validator
  and empty `data_source_proxy_whitelist` (empty = allow all). The
  proxy resolves paths against the *selected data source's* base URL,
  so arbitrary-host SSRF requires creating/editing a data source
  pointing at the target (Editor/Admin or `datasources:create/write`)
  — appending a metadata path to an ordinary Prometheus data source
  just hits Prometheus; do not report that as SSRF. Alerting contact
  points/webhooks and plugins (Infinity, Image Renderer chains) are
  independent outbound vectors.
- **Credential concentration**: `/api/datasources` lists backend
  hosts/users; `/api/admin/settings` exposes SMTP/LDAP/OAuth/DSN
  config. `secureJsonData` is encrypted at rest, but the proxy will
  query backends for you without the plaintext.
- **Prometheus secret masking is incomplete**: secret-typed fields
  render as `<secret>` (do not report those as leaked), but usernames
  and credentials embedded in target/endpoint URLs
  (`https://user:pass@host/`) are not masked; `remote_write`/
  `remote_read` reveal internal backends and usernames.
- **Alertmanager receivers** hold plaintext webhook URLs, routing
  keys, SMTP passwords; unauthenticated silences suppress alerting.
- **Logs/traces** (Loki/Tempo/Jaeger) often contain request bodies,
  Authorization headers, cookies, SQL, stack traces.

## Checklist (reachability order)

1. **Auth matrix per component** — unauthenticated, anonymous,
   viewer, default creds, leaked token: `/api/datasources`,
   `/?orgId=1`, `/api/v1/targets`, `/api/v2/status`.
2. **Version → CVE shortlist** (verify against current advisories
   and vendor backports before claiming):
   - Grafana 8.0.0-beta1–8.3.0 pre-auth plugin path traversal
     (CVE-2021-43798): arbitrary file read; high-value targets
     `grafana.ini` (`secret_key`), `grafana.db`, `/proc/self/environ`,
     cloud/k8s credential files. Use `--path-as-is`.
   - Grafana 11.0.0–11.2.x SQL Expressions (CVE-2024-9264): RCE/LFI
     only if `duckdb` is in PATH and caller is Viewer+; confirm the
     binary before reporting RCE.
   - Snapshot auth bypasses (CVE-2021-39226 / CVE-2024-1313):
     cross-org snapshot view/delete by key.
   - Plugin/MCP boundaries: archive extraction before signature
     verification, mcp-grafana destination selection — inventory
     plugin and MCP builds separately from Grafana itself.
3. **Inventory pivot** — Prometheus config/targets, PromQL `up`,
   `node_uname_info`, `kube_pod_info`, `*_build_info` series:
   internal hostnames, namespaces, exact component versions → CVE
   targeting of monitored services.
4. **SSRF pivot** — data-source creation/edit permission, then proxy
   reads of internal APIs and cloud metadata; webhook/contact-point
   outbound URLs; plugin vectors. Proof is the full internal
   response body, not a timing signal.
5. **Credential pivot** — file read → `secret_key` → decrypt
   `grafana.db` `secure_json_data`; scrape/remote_write/receiver
   credentials; prove reuse against the backend or state the reuse
   path explicitly.
6. **Logs/traces sweep** — query Loki/Tempo/Jaeger for
   `authorization`, `password`, `set-cookie`, PII within scope.
7. **Alert suppression** — silence creation rights and matcher scope;
   report as detection evasion, clean up test silences.

## ARTEX tooling

- `traffic_search` for `/api/health`, datasource lists, metrics
  responses already captured; `record_fact` versions, auth posture
  per component, and recovered inventory (redact secret values).
- `verify_path_traversal` fits the plugin static-route read shape
  against a known marker file; SSRF claims follow
  `whitebox-exploit-ssrf` bounded-proof standards.
- `report_finding` articulates the pivot chain (exposure → credential
  or SSRF → internal/cloud impact) with bound traffic for each hop,
  not just "monitoring is exposed".

## False positives

- Reachable only from localhost/trusted segment by design, or behind
  an authenticating reverse proxy — test through the real ingress.
- Grafana Enterprise URL validator or a configured
  `data_source_proxy_whitelist` actually blocking the proxy path.
- CVE-2024-9264 without `duckdb` in PATH; patched versions per
  `/api/health`; `<secret>`-masked config fields reported as leaks.
- Demo/sandbox instances with synthetic data, or intentionally
  public metrics/status pages — down-rate accordingly.
- Metadata path appended to an existing data source (resolves
  against that backend, not the metadata service).
