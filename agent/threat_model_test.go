package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestNormalizeThreatTargetConverges(t *testing.T) {
	cases := map[string]string{
		"https://Example.COM/login?next=/x": "https://example.com:443",
		"https://example.com":               "https://example.com:443",
		"example.com/admin":                 "https://example.com:443",
		"example.com:8443/app":              "https://example.com:8443",
		"http://example.com:8080/a/b":       "http://example.com:8080",
		"http://EXAMPLE.com":                "http://example.com:80",
		"/srv/checkout/../checkout/app":     "/srv/checkout/app",
		"relative/path/":                    "/relative/path",
		"":                                  "",
		"  https://example.com  ":           "https://example.com:443",
	}
	for in, want := range cases {
		if got := normalizeThreatTarget(in); got != want {
			t.Errorf("normalizeThreatTarget(%q) = %q, want %q", in, got, want)
		}
	}
	// Same target, different spellings, one key.
	a := normalizeThreatTarget("https://example.com/login")
	b := normalizeThreatTarget("EXAMPLE.com")
	if a != b {
		t.Errorf("spellings diverged: %q vs %q", a, b)
	}
}

const validThreatModel = `# Threat model

## Overview
Multi-tenant invoicing SaaS. Attacker in scope is an unauthenticated
internet user or a low-privilege tenant account. Assets that matter are
tenant invoice data, payment tokens, and the operator admin console.

## Trust boundaries
Anonymous to authenticated is enforced by session cookies; tenant to
tenant by org_id scoping in every query; user to admin by role claims
checked server-side. Crossing tenant scoping proves broken isolation.

## Attack surface
Public marketing pages and login, authenticated invoice API, admin
console on a separate subdomain, CSV import, payment webhooks.

## Severity calibration
Unauthenticated cross-tenant invoice read is high; bulk export or
payment-token access is critical; self-only profile leakage is low.
`

func TestValidateThreatModel(t *testing.T) {
	if msg := validateThreatModel(validThreatModel); msg != "" {
		t.Fatalf("valid model rejected: %s", msg)
	}
	// Chinese headings accepted.
	zh := strings.NewReplacer(
		"## Overview", "## 概述",
		"## Trust boundaries", "## 信任边界",
		"## Attack surface", "## 攻击面",
		"## Severity calibration", "## 严重度校准",
	).Replace(validThreatModel)
	if msg := validateThreatModel(zh); msg != "" {
		t.Fatalf("chinese-heading model rejected: %s", msg)
	}
	// Missing a section.
	missing := strings.Replace(validThreatModel, "## Attack surface", "## Notes", 1)
	if msg := validateThreatModel(missing); !strings.Contains(msg, "attack surface") {
		t.Fatalf("missing section not reported: %q", msg)
	}
	// Section words in body text do not count as headings.
	bodyOnly := strings.ReplaceAll(validThreatModel, "## ", "")
	if msg := validateThreatModel(bodyOnly); msg == "" {
		t.Fatal("body-only section mentions accepted")
	}
	// Too short.
	if msg := validateThreatModel("## Overview\nshort"); !strings.Contains(msg, "太短") {
		t.Fatalf("short model not reported: %q", msg)
	}
	// Too large.
	big := validThreatModel + strings.Repeat("x", threatModelMaxBytes)
	if msg := validateThreatModel(big); !strings.Contains(msg, "上限") {
		t.Fatalf("oversized model not reported: %q", msg)
	}
}

func TestThreatModelGuidanceOnlyWithTools(t *testing.T) {
	ts := NewToolSet(nil, "")
	if g := threatModelGuidanceFor("planner", ts.PlannerTools()); g == "" {
		t.Fatal("planner holds threat-model tools but got no guidance")
	}
	if g := threatModelGuidanceFor("worker", ts.WorkerTools()); g == "" {
		t.Fatal("worker holds threat-model tools but got no guidance")
	}
	if g := threatModelGuidanceFor("mainagent", ts.MainAgentTools()); g == "" {
		t.Fatal("mainagent holds threat-model tools but got no guidance")
	}
	if g := threatModelGuidanceFor("reporter", []actool.CoreTool{ts.listFindings()}); g != "" {
		t.Fatal("orphan guidance injected without threat-model tools")
	}
}

func TestThreatModelToolsInCatalog(t *testing.T) {
	byAgent := builtinToolsByAgent()
	for _, key := range []string{"planner", "worker", "mainagent"} {
		names := map[string]bool{}
		for _, tool := range byAgent[key] {
			names[tool.Name()] = true
		}
		for _, want := range []string{"set_threat_model", "get_threat_model", "amend_threat_model"} {
			if !names[want] {
				t.Errorf("%s missing %s", key, want)
			}
		}
	}
}

func TestGitRemoteIdentityConverges(t *testing.T) {
	want := "https://github.com:443/org/repo"
	for _, in := range []string{
		"git@github.com:org/repo.git",
		"git@github.com:org/repo",
		"ssh://git@github.com/org/repo.git",
		"ssh://git@github.com:22/org/repo.git",
		"git://github.com/org/repo.git",
		"https://github.com/org/repo",
		"https://github.com/org/repo.git",
		"https://user:secret@github.com/org/repo.git",
		"github.com/org/repo",
		"https://github.com/org/repo/tree/main/pkg",
	} {
		if got := normalizeThreatTarget(in); got != want {
			t.Errorf("normalizeThreatTarget(%q) = %q, want %q", in, got, want)
		}
	}
	// Self-hosted scp remote without .git still names a repository.
	if got := normalizeThreatTarget("git@git.corp.example:team/repo"); got != "https://git.corp.example:443/team/repo" {
		t.Errorf("self-hosted scp remote = %q", got)
	}
	// host:port/path stays an origin, not a repository.
	if got := normalizeThreatTarget("example.com:8443/app"); got != "https://example.com:8443" {
		t.Errorf("host:port origin = %q", got)
	}
	// Distinct repositories on one host stay distinct.
	if normalizeThreatTarget("https://github.com/org/a") == normalizeThreatTarget("https://github.com/org/b") {
		t.Error("distinct repositories merged")
	}
}

func TestCheckoutIdentityConverges(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+root)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit(root, "init", "-q")
	runGit(root, "remote", "add", "origin", "git@github.com:org/repo.git")
	sub := filepath.Join(root, "pkg", "inner")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	want := "https://github.com:443/org/repo"
	for _, in := range []string{root, sub, "https://github.com/org/repo", "git@github.com:org/repo.git"} {
		if got := normalizeThreatTarget(in); got != want {
			t.Errorf("normalizeThreatTarget(%q) = %q, want %q", in, got, want)
		}
	}
	// No remote: subdirectory converges to the repository top level.
	bare := t.TempDir()
	runGit(bare, "init", "-q")
	bareSub := filepath.Join(bare, "a", "b")
	if err := os.MkdirAll(bareSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, wantTop := normalizeThreatTarget(bareSub), cleanLocalPath(bare); got != wantTop {
		t.Errorf("no-remote subdir = %q, want toplevel %q", got, wantTop)
	}
}

func TestResolveThreatTargetSnap(t *testing.T) {
	declared := []string{"https://example.com"}
	// Page spelling snaps onto the sole declared target on its authority.
	key, display, msg := resolveThreatTarget("https://example.com/login?next=/x", declared)
	if msg != "" || key != "https://example.com:443" || display != "https://example.com" {
		t.Errorf("snap = (%q,%q,%q)", key, display, msg)
	}
	// Different authority does not snap.
	key, _, _ = resolveThreatTarget("https://example.com:8443/app", declared)
	if key != "https://example.com:8443" {
		t.Errorf("other-authority key = %q", key)
	}
	// Empty defaults to the sole declared target.
	key, display, msg = resolveThreatTarget("", declared)
	if msg != "" || key != "https://example.com:443" || display != "https://example.com" {
		t.Errorf("empty default = (%q,%q,%q)", key, display, msg)
	}
	// Two declared targets on one authority: no snap (would merge models).
	two := []string{"https://github.com/org/a", "https://github.com/org/b"}
	key, _, _ = resolveThreatTarget("https://github.com/login", two)
	if key != "https://github.com:443" {
		t.Errorf("multi-authority snap merged: %q", key)
	}
	// Exact repository identity still resolves to its declared target.
	key, display, _ = resolveThreatTarget("git@github.com:org/b.git", two)
	if key != "https://github.com:443/org/b" || display != "https://github.com/org/b" {
		t.Errorf("exact repo resolve = (%q,%q)", key, display)
	}
	// Empty with several declared: error listing them.
	if _, _, msg = resolveThreatTarget("", two); !strings.Contains(msg, "org/a") || !strings.Contains(msg, "org/b") {
		t.Errorf("empty multi error = %q", msg)
	}
	// Empty with none declared: error, no default.
	if _, _, msg = resolveThreatTarget("", nil); !strings.Contains(msg, "未声明目标") {
		t.Errorf("empty none error = %q", msg)
	}
}

func TestDeclaredThreatTargets(t *testing.T) {
	rows := []db.TaskScope{
		{Kind: "subdomain", Domain: "api.example.com", Source: "manual"},
		{Kind: "root_domain", Domain: "example.com", Source: "agent"},
		{Kind: "subdomain", Domain: "found.example.com", Source: "auto"},
		{Kind: "ip", Net: "10.0.0.5/32", Source: "manual"},
		{Kind: "cidr", Net: "10.0.0.0/24", Source: "manual"},
		{Kind: "company", Source: "manual"},
		{Kind: "keyword", Value: "acme", Source: "agent"},
	}
	got := declaredThreatTargets(rows)
	want := []string{"https://api.example.com", "https://example.com", "https://10.0.0.5"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("declaredThreatTargets = %v, want %v", got, want)
	}
}

func TestThreatModelGuidanceClosingReview(t *testing.T) {
	for _, want := range []string{"收尾复核", "get_threat_model", "replace=true", "最终报告"} {
		if !strings.Contains(threatModelGuidance, want) {
			t.Errorf("guidance missing %q", want)
		}
	}
}

func TestThreatModelFullAmendmentsNote(t *testing.T) {
	m := &db.ThreatModel{TargetKey: "https://example.com:443", Content: "body"}
	if _, ok := threatModelFull(m)["amendments_note"]; ok {
		t.Error("note present without amendments")
	}
	m.Amendments = []db.ThreatModelAmendment{{Author: "w1", Text: "correction"}}
	note, _ := threatModelFull(m)["amendments_note"].(string)
	if !strings.Contains(note, "尚未折叠") || !strings.Contains(note, "后写者为准") {
		t.Errorf("amendments_note = %q", note)
	}
}
