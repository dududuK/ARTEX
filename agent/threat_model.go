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
	"net/url"
	"path"
	"strings"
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
// identity key: URLs become scheme://host:port (host lowercased, default
// port filled in, path/query dropped — the model is per origin, not per
// page); bare hosts are treated as https origins; anything else is a
// cleaned filesystem-style path.
func normalizeThreatTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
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
	return path.Clean("/" + strings.TrimPrefix(s, "/"))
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
		"为本任务某目标立共享威胁模型基线（攻击者是谁、信任边界、攻击面、严重度定级口径），同任务其他 agent 用 get_threat_model 读同一份对齐判断，避免各自推导。content 须含四个 Markdown 章节标题：overview/trust boundaries/attack surface/severity calibration（中文标题亦可），≥400 字符。同一目标已有模型时拒绝覆盖——修正用 amend_threat_model 追加；确需重立才传 replace=true（会清空 amendments）。target 传目标 URL 或路径，系统按归一化身份（scheme://host:port 或规范化路径）键控，同一目标不同写法收敛一份。写法见 threat-modeling skill。",
		obj(map[string]any{
			"target":  str("目标 URL（如 https://example.com）或源码路径"),
			"content": str("威胁模型全文（Markdown，四章节齐全）"),
			"replace": map[string]any{"type": "boolean", "description": "true 时覆盖已有基线并清空 amendments；默认 false，拒绝覆盖"},
		}, "target", "content"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target  string `json:"target"`
				Content string `json:"content"`
				Replace bool   `json:"replace"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			key := normalizeThreatTarget(a.Target)
			if key == "" {
				return actool.Errorf("target 不能为空"), nil
			}
			if msg := validateThreatModel(a.Content); msg != "" {
				return actool.Errorf(msg), nil
			}
			m, err := t.ts.SetThreatModel(ctx, t.taskID, key, strings.TrimSpace(a.Target), a.Content, t.worker, a.Replace)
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
		"读本任务的共享威胁模型。无参返回全部模型摘要列表；传 target 返回该目标全文+amendments。开工前先读，对齐信任边界与定级口径，不要自行重新推导。目标尚无模型时返回提示，先 set_threat_model 立基线。",
		obj(map[string]any{
			"target": str("可选：目标 URL 或路径（归一化匹配）；省略则列出本任务全部模型摘要"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target string `json:"target"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Target) == "" {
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
			key := normalizeThreatTarget(a.Target)
			m, err := t.ts.GetThreatModel(ctx, t.taskID, key)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if m == nil {
				return actool.Text(fmt.Sprintf("目标 %s 尚无威胁模型。先 set_threat_model 立基线（四章节齐全），或无参调用 get_threat_model 看本任务已有模型。", key)), nil
			}
			return jsonResult(m)
		})
}

func (t *ToolSet) amendThreatModel() actool.CoreTool {
	return t.writeExpTool("amend_threat_model",
		"给已有威胁模型追加一条修正（新发现的信任边界、攻击面变化、定级口径调整），记录作者与时间，不改基线原文。amendment ≥80 字符，写清改了什么、依据什么证据；每模型上限 40 条。目标尚无模型时先 set_threat_model。",
		obj(map[string]any{
			"target":    str("目标 URL 或路径（归一化匹配）"),
			"amendment": str("修正内容（≥80 字符，含依据）"),
		}, "target", "amendment"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target    string `json:"target"`
				Amendment string `json:"amendment"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			key := normalizeThreatTarget(a.Target)
			if key == "" {
				return actool.Errorf("target 不能为空"), nil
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
const threatModelGuidance = "\n\n**共享威胁模型**：本任务每个目标立一份威胁模型基线（set_threat_model：overview/trust boundaries/attack surface/severity calibration 四章节），全任务共用同一份信任边界与定级口径。planner 任务开始先立基线（或派首个意图立）；worker 开工先 get_threat_model 对齐，不要自行重新推导边界。发现新边界/攻击面/定级调整用 amend_threat_model 追加，不要覆盖基线。写法见 threat-modeling skill。"

func threatModelGuidanceFor(agentKey string, tools []actool.CoreTool) string {
	for _, tool := range tools {
		switch tool.Name() {
		case "set_threat_model", "get_threat_model", "amend_threat_model":
			return threatModelGuidance
		}
	}
	return ""
}
