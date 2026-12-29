package agent

// Task-scoped shared threat model tools, distilled from Strix's
// threat_model design (usestrix/strix, Apache-2.0): one agent derives the
// model — who the attacker is, where the trust boundaries sit, what the
// attack surface is, what counts as critical — and every other agent on
// the same task reads it back instead of re-deriving trust boundaries and
// severity calibration from scratch. Corrections append as amendments;
// the baseline is never silently overwritten by a parallel worker.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	threatModelMinChars     = 400
	threatModelMaxBytes     = 512 << 10
	amendmentMinChars       = 80
	threatModelSummaryRunes = 240
)

// Required sections with accepted heading aliases (English / Chinese).
// A heading line counts when it contains one alias, case-insensitively.
var threatModelSections = []struct {
	Name    string
	Aliases []string
}{
	{"overview", []string{"overview", "概述", "总览", "目标概述"}},
	{"trust boundaries", []string{"trust boundar", "信任边界"}},
	{"attack surface", []string{"attack surface", "攻击面"}},
	{"severity calibration", []string{"severity calibration", "严重度校准", "定级口径", "严重程度校准"}},
}

// normalizeThreatTarget folds the spellings of one target into a single
// identity key (Strix _target_identity, distilled):
//   - web URLs become scheme://host:port (host lowercased, default port
//     filled in, path/query dropped — the model is per origin, not per
//     page); bare hosts are treated as https origins;
//   - git remotes (scp-style, ssh/git transport, *.git URLs, known code
//     hosts) keep their repository path, so every clone spelling of one
//     repository — and a checkout of it — lands on one key;
//   - an existing local directory is keyed by its git remote, else its
//     repository top level, else its resolved path;
//   - anything else is a cleaned filesystem-style path.
func normalizeThreatTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if key, ok := gitRemoteIdentity(s); ok {
		return key
	}
	if dir, ok := localThreatDir(s); ok {
		if remote := gitReadOnly(dir, "config", "--get", "remote.origin.url"); remote != "" {
			if key, ok := gitRemoteIdentity(remote); ok {
				return key
			}
		}
		if top := gitReadOnly(dir, "rev-parse", "--show-toplevel"); top != "" {
			return cleanLocalPath(top)
		}
		return dir
	}
	candidate := s
	if !strings.Contains(candidate, "://") {
		// Bare host[:port][/path] with a dot or port reads as an origin;
		// otherwise it is a checkout/path target.
		head := strings.SplitN(candidate, "/", 2)[0]
		if strings.Contains(head, ".") || strings.Contains(head, ":") {
			candidate = "https://" + candidate
		}
	}
	if u, err := url.Parse(candidate); err == nil && u.Host != "" &&
		(u.Scheme == "http" || u.Scheme == "https") {
		return originIdentity(u)
	}
	return path.Clean("/" + strings.TrimPrefix(s, "/"))
}

// originIdentity is scheme://host:port with the default port filled in.
func originIdentity(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return scheme + "://" + host + ":" + port
}

// threatAuthority is host:port (default port by scheme; bare hosts and
// scp-style git targets read as https/443). "" when the target has none.
func threatAuthority(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if m := scpGitRemote.FindStringSubmatch(s); m != nil && !strings.Contains(s, "://") {
		return strings.ToLower(m[1]) + ":443"
	}
	candidate := s
	if !strings.Contains(candidate, "://") {
		head := strings.SplitN(candidate, "/", 2)[0]
		if !strings.Contains(head, ".") && !strings.Contains(head, ":") {
			return ""
		}
		candidate = "https://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "ssh":
			port = "22"
		case "git":
			port = "9418"
		default:
			port = "443"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

var scpGitRemote = regexp.MustCompile(`^(?:[^@/]+@)?([^:/]+):(.+)$`)

// codeHosts are hosts whose /owner/repo URLs name a repository, so the
// path is part of the identity even without a .git suffix.
var codeHosts = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true,
	"codeberg.org": true, "gitee.com": true, "git.sr.ht": true,
}

// gitRemoteIdentity collapses every clone spelling of one repository —
// git@host:org/repo.git, ssh://git@host/org/repo.git,
// https://host/org/repo(.git) — onto https://host:port/org/repo, the
// same key a checkout of that repository produces. Transport scheme and
// embedded credentials say nothing about which repository it is.
func gitRemoteIdentity(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	fromGitTransport := false
	if !strings.Contains(s, "://") {
		// Bare code-host spelling: github.com/org/repo(.git)
		if head := strings.ToLower(strings.SplitN(s, "/", 2)[0]); codeHosts[head] {
			s = "https://" + s
		} else if m := scpGitRemote.FindStringSubmatch(s); m != nil && strings.Contains(m[2], "/") {
			// scp-style git@host:org/repo — but host:port/path is an
			// origin spelling, claimed by the origin rule.
			if _, err := net.LookupPort("tcp", strings.SplitN(m[2], "/", 2)[0]); err == nil {
				return "", false
			}
			s = "https://" + m[1] + "/" + strings.TrimPrefix(m[2], "/")
			fromGitTransport = true
		} else {
			return "", false
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", false
	}
	switch strings.ToLower(u.Scheme) {
	case "ssh", "git", "git+ssh":
		fromGitTransport = true
	case "http", "https":
		p := strings.TrimSuffix(u.Path, "/")
		if !fromGitTransport && !strings.HasSuffix(strings.ToLower(p), ".git") &&
			!codeHosts[strings.ToLower(u.Hostname())] {
			return "", false
		}
		if len(strings.Split(strings.Trim(p, "/"), "/")) < 2 {
			return "", false
		}
	default:
		return "", false
	}
	// Collapse transport onto https (default port follows), drop
	// credentials/query/fragment.
	u.Scheme = "https"
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	if u.Port() == "22" || u.Port() == "9418" {
		u.Host = u.Hostname()
	}
	repoPath := path.Clean("/" + strings.Trim(u.Path, "/"))
	repoPath = strings.TrimSuffix(repoPath, ".git")
	if repoPath == "/" || repoPath == "." {
		return "", false
	}
	// Code-host web URLs may carry /tree/... etc. after owner/repo.
	if codeHosts[strings.ToLower(u.Hostname())] {
		parts := strings.Split(strings.Trim(repoPath, "/"), "/")
		if len(parts) > 2 && strings.ToLower(u.Hostname()) != "gitlab.com" {
			repoPath = "/" + parts[0] + "/" + parts[1]
		}
	}
	return originIdentity(u) + repoPath, true
}

// localThreatDir resolves raw to an existing local directory, or reports
// false. URLs and scp-style remotes are never local directories.
func localThreatDir(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "://") {
		return "", false
	}
	if m := scpGitRemote.FindStringSubmatch(s); m != nil && strings.Contains(m[2], "/") &&
		!strings.HasPrefix(s, "/") && !strings.HasPrefix(s, ".") && !strings.HasPrefix(s, "~") {
		if _, err := os.Stat(s); err != nil {
			return "", false
		}
	}
	if strings.HasPrefix(s, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			s = filepath.Join(home, s[2:])
		}
	}
	abs, err := filepath.Abs(s)
	if err != nil {
		return "", false
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", false
	}
	return cleanLocalPath(abs), true
}

func cleanLocalPath(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	return filepath.Clean(p)
}

// gitReadOnly runs one fixed read-only git query in dir with a 10s
// timeout. Arguments are constants chosen by the caller; the only
// variable is dir, passed as a single argv entry after -C (an absolute
// path, never shell-joined). fsmonitor/hooks are disabled so a hostile
// checkout config cannot turn a query into code execution.
func gitReadOnly(dir string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	full := append([]string{"-C", dir, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.Output()
	if err != nil || len(out) > 4096 {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// declaredThreatTargets converts the task's deliberately-declared scope
// rows into target spellings for snapping. ARTEX tasks have no structured
// target field; task_scope is the authorization edge, and its manual /
// agent rows are the declared targets. Auto rows (hosts a worker merely
// touched) are excluded — snapping onto discovered hosts would grow the
// declared set as the scan proceeds. Company/ICP/keyword/CIDR rows name
// a set, not one target, and are excluded too.
func declaredThreatTargets(rows []db.TaskScope) []string {
	var out []string
	for _, row := range rows {
		if row.Source != "manual" && row.Source != "agent" {
			continue
		}
		switch row.Kind {
		case "subdomain", "root_domain":
			if row.Domain != "" {
				out = append(out, "https://"+row.Domain)
			}
		case "ip":
			ip, ipnet, err := net.ParseCIDR(row.Net)
			if err != nil {
				continue
			}
			if ones, bits := ipnet.Mask.Size(); ones == bits {
				host := ip.String()
				if strings.Contains(host, ":") {
					host = "[" + host + "]"
				}
				out = append(out, "https://"+host)
			}
		}
	}
	return out
}

// resolveThreatTarget is the single resolution chain for all three tools
// (Strix _resolve_target + _snap_to_scan_target, distilled): fold raw to
// its identity, snap onto a declared task target when it recognizably
// names one, and default an empty target to the sole declared target.
// Returns (identityKey, displaySpelling, errorMessage).
func resolveThreatTarget(raw string, declared []string) (string, string, string) {
	type knownTarget struct{ spelling, key, authority string }
	var known []knownTarget
	seen := map[string]bool{}
	for _, d := range declared {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		key := normalizeThreatTarget(d)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		known = append(known, knownTarget{d, key, threatAuthority(d)})
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		switch len(known) {
		case 1:
			return known[0].key, known[0].spelling, ""
		case 0:
			return "", "", "target 不能为空：传目标 host、URL、应用或仓库路径（本任务未声明目标，无法默认）"
		default:
			names := make([]string, len(known))
			for i, k := range known {
				names[i] = k.spelling
			}
			return "", "", "target 不能为空：本任务声明了多个目标，请指明其一：" + strings.Join(names, "、")
		}
	}
	key := normalizeThreatTarget(s)
	for _, k := range known {
		if k.key == key {
			return k.key, k.spelling, ""
		}
	}
	// Snap by authority only when exactly one declared target lives on
	// it: two declared targets on one host are distinguished by path,
	// and snapping to "the host" would merge distinct models.
	if authority := threatAuthority(s); authority != "" {
		var hosted []knownTarget
		for _, k := range known {
			if k.authority == authority {
				hosted = append(hosted, k)
			}
		}
		if len(hosted) == 1 {
			return hosted[0].key, hosted[0].spelling, ""
		}
	}
	return key, s, ""
}

// resolveToolThreatTarget fetches the declared targets and resolves raw
// through resolveThreatTarget. A scope lookup failure is surfaced rather
// than silently resolving unsnapped (which could fork the baseline).
func (t *ToolSet) resolveToolThreatTarget(raw string) (string, string, string) {
	var declared []string
	if t.as != nil && t.taskID > 0 {
		rows, err := t.as.ListTaskScope(t.taskID)
		if err != nil {
			return "", "", "读取任务声明目标（task_scope）失败：" + err.Error()
		}
		declared = declaredThreatTargets(rows)
	}
	return resolveThreatTarget(raw, declared)
}

// validateThreatModel checks length bounds and required-section headings.
// Returns a model-facing error string, "" when valid.
func validateThreatModel(content string) string {
	if len(content) > threatModelMaxBytes {
		return fmt.Sprintf("content 超过上限 %d 字节（当前 %d），请精简后重试", threatModelMaxBytes, len(content))
	}
	if n := utf8.RuneCountInString(strings.TrimSpace(content)); n < threatModelMinChars {
		return fmt.Sprintf("content 太短（%d 字符，下限 %d）：威胁模型要写清攻击者、信任边界、攻击面与定级口径，空话基线不如不立", n, threatModelMinChars)
	}
	var headings []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			headings = append(headings, strings.ToLower(strings.TrimLeft(line, "# ")))
		}
	}
	var missing []string
	for _, sec := range threatModelSections {
		found := false
		for _, h := range headings {
			for _, alias := range sec.Aliases {
				if strings.Contains(h, alias) {
					found = true
				}
			}
		}
		if !found {
			missing = append(missing, sec.Name)
		}
	}
	if len(missing) > 0 {
		return "缺少必填章节标题（Markdown 标题行，中英文均可）：" + strings.Join(missing, "、") +
			"。四章节须齐全：overview（概述）/ trust boundaries（信任边界）/ attack surface（攻击面）/ severity calibration（严重度校准）"
	}
	return ""
}

func threatModelSummary(m *db.ThreatModel) map[string]any {
	excerpt := []rune(strings.TrimSpace(m.Content))
	if len(excerpt) > threatModelSummaryRunes {
		excerpt = excerpt[:threatModelSummaryRunes]
	}
	return map[string]any{
		"target_key":     m.TargetKey,
		"target":         m.Target,
		"author":         m.Author,
		"amendments":     len(m.Amendments),
		"excerpt":        string(excerpt),
		"created_at":     m.CreatedAt,
		"updated_at":     m.UpdatedAt,
		"read_full_with": "get_threat_model(target=\"" + m.TargetKey + "\")",
	}
}

func (t *ToolSet) setThreatModel() actool.CoreTool {
	return t.writeExpTool("set_threat_model",
		"为本任务某目标立共享威胁模型基线（攻击者是谁、信任边界、攻击面、严重度定级口径），同任务其他 agent 用 get_threat_model 读同一份对齐判断，避免各自推导。content 须含四个 Markdown 章节标题：overview/trust boundaries/attack surface/severity calibration（中文标题亦可），≥400 字符。同一目标已有模型时拒绝覆盖——修正用 amend_threat_model 追加；确需重立才传 replace=true（会清空 amendments）。target 传目标 URL、仓库克隆地址或本地 checkout 路径，系统按归一化身份键控（web 按 scheme://host:port，仓库按远程地址、checkout 子目录收敛到同一仓库），并吸附到任务声明目标（task_scope）；本任务只声明一个目标时 target 可省略。写法见 threat-modeling skill。",
		obj(map[string]any{
			"target":  str("目标 URL（如 https://example.com）、仓库克隆地址或本地 checkout 路径；任务只声明一个目标时可省略"),
			"content": str("威胁模型全文（Markdown，四章节齐全）"),
			"replace": map[string]any{"type": "boolean", "description": "true 时覆盖已有基线并清空 amendments；默认 false，拒绝覆盖"},
		}, "content"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target  string `json:"target"`
				Content string `json:"content"`
				Replace bool   `json:"replace"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			key, display, msg := t.resolveToolThreatTarget(a.Target)
			if msg != "" {
				return actool.Errorf(msg), nil
			}
			if msg := validateThreatModel(a.Content); msg != "" {
				return actool.Errorf(msg), nil
			}
			m, err := t.ts.SetThreatModel(ctx, t.taskID, key, display, a.Content, t.worker, a.Replace)
			if errors.Is(err, db.ErrThreatModelExists) {
				return actool.Errorf(fmt.Sprintf("目标 %s 已有威胁模型基线，未覆盖。请先 get_threat_model 阅读，修正用 amend_threat_model 追加；确需推翻重立才传 replace=true。", key)), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "model": threatModelSummary(m)})
		})
}

func (t *ToolSet) getThreatModel() actool.CoreTool {
	return t.readExpTool("get_threat_model",
		"读本任务的共享威胁模型。传 target 返回该目标全文+amendments（target 按归一化身份匹配并吸附到任务声明目标，checkout 路径与克隆地址同键）；省略 target 时任务只声明一个目标则默认该目标，声明多个则报错列出，未声明则列出全部模型摘要。开工前先读，对齐信任边界与定级口径，不要自行重新推导。目标尚无模型时返回提示，先 set_threat_model 立基线。",
		obj(map[string]any{
			"target": str("可选：目标 URL、仓库克隆地址或本地 checkout 路径；省略时按任务声明目标默认/报错，未声明则列全部摘要"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target string `json:"target"`
			}
			_ = json.Unmarshal(in, &a)
			key, _, msg := t.resolveToolThreatTarget(a.Target)
			if strings.TrimSpace(a.Target) == "" && strings.Contains(msg, "未声明目标") {
				// No declared target to default to: fall back to listing
				// every model on the task (discovery path).
				key = ""
			} else if msg != "" {
				return actool.Errorf(msg), nil
			}
			if key == "" {
				models, err := t.ts.ListThreatModels(ctx, t.taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if len(models) == 0 {
					return actool.Text("本任务尚无威胁模型。任务开始应先由 planner（或首个 worker）用 set_threat_model 为目标立基线（四章节：overview/trust boundaries/attack surface/severity calibration），其余 agent 再读它对齐。"), nil
				}
				summaries := make([]map[string]any, 0, len(models))
				for _, m := range models {
					summaries = append(summaries, threatModelSummary(m))
				}
				return jsonResult(map[string]any{"models": summaries})
			}
			m, err := t.ts.GetThreatModel(ctx, t.taskID, key)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if m == nil {
				return actool.Text(fmt.Sprintf("目标 %s 尚无威胁模型。先 set_threat_model 立基线（四章节齐全），或无参调用 get_threat_model 看本任务已有模型。", key)), nil
			}
			return jsonResult(threatModelFull(m))
		})
}

// threatModelFull is the get_threat_model payload: the model plus, when
// amendments exist, the reading rule for them (Strix amendments_note).
func threatModelFull(m *db.ThreatModel) map[string]any {
	raw, _ := json.Marshal(m)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if len(m.Amendments) > 0 {
		out["amendments_note"] = "amendments 是基线写就之后追加的修正，尚未折叠进正文；把它们当作模型的一部分读，与正文冲突时以后写者为准。"
	}
	return out
}

func (t *ToolSet) amendThreatModel() actool.CoreTool {
	return t.writeExpTool("amend_threat_model",
		"给已有威胁模型追加一条修正（新发现的信任边界、攻击面变化、定级口径调整），记录作者与时间，不改基线原文。amendment ≥80 字符，写清改了什么、依据什么证据；每模型上限 40 条。目标尚无模型时先 set_threat_model。",
		obj(map[string]any{
			"target":    str("目标 URL、仓库克隆地址或本地 checkout 路径；任务只声明一个目标时可省略"),
			"amendment": str("修正内容（≥80 字符，含依据）"),
		}, "amendment"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target    string `json:"target"`
				Amendment string `json:"amendment"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			key, _, msg := t.resolveToolThreatTarget(a.Target)
			if msg != "" {
				return actool.Errorf(msg), nil
			}
			if n := utf8.RuneCountInString(strings.TrimSpace(a.Amendment)); n < amendmentMinChars {
				return actool.Errorf(fmt.Sprintf("amendment 太短（%d 字符，下限 %d）：写清修正了什么、依据什么证据", n, amendmentMinChars)), nil
			}
			m, err := t.ts.AmendThreatModel(ctx, t.taskID, key, t.worker, strings.TrimSpace(a.Amendment))
			if errors.Is(err, db.ErrThreatModelNotFound) {
				return actool.Errorf(fmt.Sprintf("目标 %s 尚无威胁模型，无法追加修正。先 set_threat_model 立基线。", key)), nil
			}
			if errors.Is(err, db.ErrAmendmentLimit) {
				return actool.Errorf(fmt.Sprintf("目标 %s 的 amendments 已达上限 %d 条。基线已严重过时时用 set_threat_model(replace=true) 重立。", key, db.MaxThreatModelAmendments)), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "model": threatModelSummary(m)})
		})
}

// threatModelGuidance is injected at assembly (like findingWorkflowTools)
// rather than edited into editable prompt seeds, so it reaches every
// deployment. Only agents actually holding a threat-model tool see it.
const threatModelGuidance = "\n\n**共享威胁模型**：本任务每个目标立一份威胁模型基线（set_threat_model：overview/trust boundaries/attack surface/severity calibration 四章节），全任务共用同一份信任边界与定级口径。planner 任务开始先立基线（或派首个意图立）；worker 开工先 get_threat_model 对齐，不要自行重新推导边界。发现新边界/攻击面/定级调整用 amend_threat_model 追加，不要覆盖基线。**收尾复核（必做）**：planner 判定任务完成/写最终报告前，必须对每个目标 get_threat_model 回读正文与 amendments，对照实测结论；有 amendments 或正文与实测不符（边界被证伪、推断已被证实/推翻）时，用 set_threat_model(replace=true) 把修正折叠进正文再收尾——留在 amendments 里的修正最终读者看不到；正文已与实测一致才可原样保留。写法见 threat-modeling skill。"

func threatModelGuidanceFor(agentKey string, tools []actool.CoreTool) string {
	for _, tool := range tools {
		switch tool.Name() {
		case "set_threat_model", "get_threat_model", "amend_threat_model":
			return threatModelGuidance
		}
	}
	return ""
}
