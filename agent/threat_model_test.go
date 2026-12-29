package agent

import (
	"strings"
	"testing"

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
