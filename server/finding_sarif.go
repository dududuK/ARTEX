package server

// SARIF 2.1.0 export of findings (format=sarif on findingsExport).
//
// Design reference: Strix strix/report/sarif.py (Apache-2.0), distilled and
// rewritten for ARTEX's finding model — one rule per VulnClass, one result
// per finding, stable partialFingerprints for GitHub code-scanning dedup.
// The full report body and traffic evidence are deliberately NOT embedded:
// message is truncated and properties carry reference ids only, so the file
// stays small and sensitive evidence does not leak into external tooling.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	EndTimeUTC          string `json:"endTimeUtc,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID                   string           `json:"id"`
	Name                 string           `json:"name"`
	ShortDescription     sarifMessage     `json:"shortDescription"`
	DefaultConfiguration *sarifRuleConfig `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any   `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifLogicalLocation struct {
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"`
}

// vulnClassCWE maps recognizable vulnerability-class keywords (Chinese and
// English, as agents write VulnClass free-form) to a CWE id. Classes that do
// not match are exported without a CWE rather than guessed.
var vulnClassCWE = []struct {
	keywords []string
	cwe      int
}{
	{[]string{"sql注入", "sql injection", "sqli"}, 89},
	{[]string{"命令注入", "command injection", "rce", "远程代码执行", "代码执行"}, 78},
	{[]string{"xss", "跨站脚本", "cross-site scripting"}, 79},
	{[]string{"ssrf", "服务端请求伪造", "server-side request forgery"}, 918},
	{[]string{"xxe", "xml外部实体", "xml external"}, 611},
	{[]string{"ssti", "模板注入", "template injection"}, 1336},
	{[]string{"路径穿越", "目录穿越", "path traversal", "lfi", "任意文件读取", "文件包含"}, 22},
	{[]string{"任意文件上传", "文件上传", "file upload", "unrestricted upload"}, 434},
	{[]string{"idor", "越权", "水平越权", "垂直越权", "broken access", "访问控制"}, 862},
	{[]string{"未授权访问", "未授权", "unauthorized access", "missing authentication"}, 306},
	{[]string{"弱口令", "弱密码", "weak password", "默认口令", "默认密码"}, 521},
	{[]string{"csrf", "跨站请求伪造", "cross-site request forgery"}, 352},
	{[]string{"反序列化", "deserialization"}, 502},
	{[]string{"信息泄露", "信息泄漏", "敏感信息", "information disclosure", "information exposure"}, 200},
	{[]string{"目录遍历", "directory listing", "目录列举"}, 548},
	{[]string{"开放重定向", "url重定向", "open redirect"}, 601},
	{[]string{"jwt", "令牌伪造"}, 347},
	{[]string{"oauth"}, 863},
	{[]string{"竞态", "race condition"}, 362},
	{[]string{"业务逻辑", "business logic"}, 840},
	{[]string{"nosql"}, 943},
	{[]string{"ldap注入", "ldap injection"}, 90},
	{[]string{"xpath注入", "xpath injection"}, 643},
	{[]string{"原型污染", "prototype pollution"}, 1321},
	{[]string{"请求走私", "request smuggling"}, 444},
	{[]string{"点击劫持", "clickjacking"}, 1021},
	{[]string{"cors", "跨域"}, 942},
	{[]string{"硬编码", "hardcoded"}, 798},
	{[]string{"明文传输", "cleartext", "未加密传输"}, 319},
	{[]string{"证书校验", "ssl校验", "tls校验", "certificate validation"}, 295},
	{[]string{"拒绝服务", "dos", "denial of service"}, 400},
	{[]string{"缓冲区溢出", "buffer overflow"}, 120},
	{[]string{"整数溢出", "integer overflow"}, 190},
	{[]string{"空指针", "null pointer"}, 476},
	{[]string{"日志注入", "log injection"}, 117},
	{[]string{"csv注入", "公式注入", "csv injection"}, 1236},
	{[]string{"子域名接管", "subdomain takeover"}, 350},
	{[]string{"缓存投毒", "cache poisoning"}, 444},
	{[]string{"mass assignment", "批量赋值"}, 915},
	{[]string{"graphql"}, 200},
}

// sarifCWEForClass returns the CWE id for a VulnClass, or 0 when unrecognized.
// An explicit "CWE-NNN" written in the class name wins over keyword matching.
func sarifCWEForClass(vulnClass string) int {
	lower := strings.ToLower(vulnClass)
	if i := strings.Index(lower, "cwe-"); i >= 0 {
		rest := lower[i+4:]
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end > 0 {
			if n, err := strconv.Atoi(rest[:end]); err == nil && n > 0 {
				return n
			}
		}
	}
	for _, m := range vulnClassCWE {
		for _, kw := range m.keywords {
			if strings.Contains(lower, kw) {
				return m.cwe
			}
		}
	}
	return 0
}

// sarifRuleID derives a stable, ASCII rule id from a VulnClass. A short hash
// suffix keeps distinct non-ASCII classes (whose slugs collapse) apart.
func sarifRuleID(vulnClass string) string {
	slug := sarifSlug(vulnClass)
	sum := sha256.Sum256([]byte(normalizeForFingerprint(vulnClass)))
	suffix := hex.EncodeToString(sum[:])[:8]
	if slug == "" {
		return "artex/vuln-" + suffix
	}
	return "artex/" + slug + "-" + suffix
}

func sarifSlug(s string) string {
	var b strings.Builder
	lastDash := true
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func normalizeForFingerprint(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
}

func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case db.SeverityCritical, db.SeverityHigh:
		return "error"
	case db.SeverityMedium:
		return "warning"
	default: // low and anything unknown
		return "note"
	}
}

// sarifSecuritySeverity is GitHub code-scanning's 0-10 rule score.
func sarifSecuritySeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case db.SeverityCritical:
		return "9.0"
	case db.SeverityHigh:
		return "7.0"
	case db.SeverityMedium:
		return "4.0"
	default:
		return "2.0"
	}
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case db.SeverityCritical:
		return 4
	case db.SeverityHigh:
		return 3
	case db.SeverityMedium:
		return 2
	case db.SeverityLow:
		return 1
	}
	return 0
}

// sarifAssetURI renders an asset as a location URI, or "" when the asset has
// no network identity (app/company records become logical locations).
func sarifAssetURI(a *db.Asset) string {
	if a == nil {
		return ""
	}
	if u := strings.TrimSpace(a.URL); u != "" {
		return u
	}
	if d := strings.TrimSpace(a.Domain); d != "" {
		return "https://" + d + "/"
	}
	if ip := strings.TrimSpace(a.IP); ip != "" {
		host := ip
		if strings.Contains(ip, ":") && !strings.HasPrefix(ip, "[") {
			host = "[" + ip + "]"
		}
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("https://%s:%d/", host, *a.Port)
		}
		return "https://" + host + "/"
	}
	return ""
}

func sarifAssetLabel(a *db.Asset) string {
	if a == nil {
		return ""
	}
	for _, v := range []string{a.URL, a.Domain, a.IP, a.AppName, a.BundleID, a.ServiceName, a.RootDomain} {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// sarifLocations builds result locations from anchored assets. Findings with
// no resolvable asset get a logical location named after the finding so the
// result is still well-formed; consumers that require physical locations
// (GitHub) will simply not pin it to a file.
func sarifLocations(f *db.DBFinding, assets map[int64]*db.Asset) []sarifLocation {
	var locs []sarifLocation
	seen := map[string]bool{}
	for _, id := range f.AssetIDs {
		a := assets[id]
		uri := sarifAssetURI(a)
		if uri != "" {
			if seen[uri] {
				continue
			}
			seen[uri] = true
			locs = append(locs, sarifLocation{
				PhysicalLocation: &sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: uri},
				},
			})
			continue
		}
		if label := sarifAssetLabel(a); label != "" && !seen["logical:"+label] {
			seen["logical:"+label] = true
			locs = append(locs, sarifLocation{
				LogicalLocations: []sarifLogicalLocation{{Name: label, Kind: "resource"}},
			})
		}
		if len(locs) >= 10 {
			break
		}
	}
	if len(locs) == 0 {
		name := strings.TrimSpace(f.Name)
		if name == "" {
			name = strings.TrimSpace(f.VulnClass)
		}
		if name == "" {
			name = "finding"
		}
		locs = append(locs, sarifLocation{
			LogicalLocations: []sarifLogicalLocation{{Name: name, Kind: "resource"}},
		})
	}
	return locs
}

// sarifFingerprint is stable across exports of the same finding so GitHub
// code-scanning dedupes instead of reopening alerts: normalized class +
// asset identity + normalized title. Finding id is deliberately excluded.
func sarifFingerprint(f *db.DBFinding, assets map[int64]*db.Asset) string {
	var assetKeys []string
	for _, id := range f.AssetIDs {
		if label := sarifAssetLabel(assets[id]); label != "" {
			assetKeys = append(assetKeys, normalizeForFingerprint(label))
		}
	}
	sort.Strings(assetKeys)
	title := f.Name
	if strings.TrimSpace(title) == "" {
		title = f.VulnClass
	}
	raw := normalizeForFingerprint(f.VulnClass) + "\x00" +
		strings.Join(assetKeys, ",") + "\x00" +
		normalizeForFingerprint(title)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// buildSARIF converts findings to a SARIF 2.1.0 log. verdicts maps finding
// id to its latest completed retest verdict (reproduced/fixed/inconclusive);
// findings absent from the map are labeled unverified, never confirmed.
func buildSARIF(fs []*db.DBFinding, assets map[int64]*db.Asset, verdicts map[int64]string, version string, now time.Time) sarifLog {
	type ruleAgg struct {
		rule     sarifRule
		maxRank  int
		severity string
	}
	aggs := map[string]*ruleAgg{}
	var ruleOrder []string
	results := make([]sarifResult, 0, len(fs))

	for _, f := range fs {
		class := strings.TrimSpace(f.VulnClass)
		if class == "" {
			class = "未分类"
		}
		ruleID := sarifRuleID(class)
		agg, ok := aggs[ruleID]
		if !ok {
			tags := []string{"security"}
			props := map[string]any{}
			if cwe := sarifCWEForClass(class); cwe > 0 {
				tags = append(tags, fmt.Sprintf("external/cwe/cwe-%d", cwe))
				props["cwe"] = fmt.Sprintf("CWE-%d", cwe)
			}
			props["tags"] = tags
			agg = &ruleAgg{rule: sarifRule{
				ID:               ruleID,
				Name:             class,
				ShortDescription: sarifMessage{Text: class},
				Properties:       props,
			}}
			aggs[ruleID] = agg
			ruleOrder = append(ruleOrder, ruleID)
		}
		if r := severityRank(f.Severity); r > agg.maxRank {
			agg.maxRank = r
			agg.severity = f.Severity
		}

		title := strings.TrimSpace(f.Name)
		if title == "" {
			title = class
		}
		msg := title
		if summary := truncateRunes(strings.TrimSpace(f.Summary), 500); summary != "" {
			msg = title + " — " + summary
		}

		verdict := strings.TrimSpace(verdicts[f.ID])
		verification := verdict
		if verification == "" {
			verification = "unverified"
		}
		props := map[string]any{
			"severity":     f.Severity,
			"status":       f.Status,
			"verification": verification,
			"verified":     verdict != "",
			"finding_id":   f.ID,
		}
		if f.TaskID != nil {
			props["task_id"] = *f.TaskID
		}
		if !f.CreatedAt.IsZero() {
			props["created_at"] = f.CreatedAt.UTC().Format(time.RFC3339)
		}
		if f.ExportCaseID > 0 {
			props["export_case_id"] = f.ExportCaseID
			if len(f.ExportMemberIDs) > 0 {
				props["export_member_ids"] = f.ExportMemberIDs
			}
		}

		results = append(results, sarifResult{
			RuleID:    ruleID,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: msg},
			Locations: sarifLocations(f, assets),
			PartialFingerprints: map[string]string{
				"artexFinding/v1": sarifFingerprint(f, assets),
			},
			Properties: props,
		})
	}

	rules := make([]sarifRule, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		agg := aggs[id]
		agg.rule.DefaultConfiguration = &sarifRuleConfig{Level: sarifLevel(agg.severity)}
		agg.rule.Properties["security-severity"] = sarifSecuritySeverity(agg.severity)
		rules = append(rules, agg.rule)
	}

	return sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "ARTEX",
				Version:        version,
				InformationURI: "https://github.com/dududuK/ARTEX",
				Rules:          rules,
			}},
			Invocations: []sarifInvocation{{
				ExecutionSuccessful: true,
				EndTimeUTC:          now.UTC().Format(time.RFC3339),
			}},
			Results: results,
		}},
	}
}
