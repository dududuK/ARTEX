package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func sarifTestFindings() ([]*db.DBFinding, map[int64]*db.Asset) {
	taskID := int64(7)
	port := 8443
	fs := []*db.DBFinding{
		{
			ID: 1, TaskID: &taskID, VulnClass: "SQL注入", Name: "登录接口 SQL 注入",
			Severity: db.SeverityCritical, Status: db.FindingConfirmed,
			Summary: "id 参数未过滤", AssetIDs: []int64{10},
			CreatedAt: time.Date(2026, 12, 29, 1, 2, 3, 0, time.UTC),
		},
		{
			ID: 2, TaskID: &taskID, VulnClass: "SQL注入", Name: "搜索接口 SQL 注入",
			Severity: db.SeverityHigh, Status: db.FindingPending,
			Summary: "q 参数拼接", AssetIDs: []int64{10},
		},
		{
			ID: 3, VulnClass: "XSS", Name: "评论区存储型 XSS",
			Severity: db.SeverityMedium, Status: db.FindingPending, AssetIDs: []int64{11},
		},
		{
			ID: 4, VulnClass: "某种未知问题", Name: "待定性观察",
			Severity: db.SeverityLow, Status: db.FindingIgnored,
		},
	}
	assets := map[int64]*db.Asset{
		10: {ID: 10, Type: "service", URL: "https://example.com/login"},
		11: {ID: 11, Type: "ip", IP: "203.0.113.5", Port: &port},
	}
	return fs, assets
}

func TestBuildSARIFStructureAndMapping(t *testing.T) {
	fs, assets := sarifTestFindings()
	log := buildSARIF(fs, assets, map[int64]string{1: "reproduced"}, "v-test",
		time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))

	if log.Version != "2.1.0" || !strings.Contains(log.Schema, "sarif-2.1.0") {
		t.Fatalf("version/schema = %q %q", log.Version, log.Schema)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d", len(log.Runs))
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "ARTEX" || run.Tool.Driver.Version != "v-test" {
		t.Fatalf("driver = %+v", run.Tool.Driver)
	}
	// Rule dedup: 4 findings, 3 distinct classes.
	if len(run.Tool.Driver.Rules) != 3 {
		t.Fatalf("rules = %d, want 3: %+v", len(run.Tool.Driver.Rules), run.Tool.Driver.Rules)
	}
	if len(run.Results) != 4 {
		t.Fatalf("results = %d", len(run.Results))
	}

	// Same class shares a rule; levels map critical/high→error,
	// medium→warning, low→note.
	if run.Results[0].RuleID != run.Results[1].RuleID {
		t.Fatalf("same-class rule ids differ: %q vs %q", run.Results[0].RuleID, run.Results[1].RuleID)
	}
	wantLevels := []string{"error", "error", "warning", "note"}
	for i, want := range wantLevels {
		if run.Results[i].Level != want {
			t.Fatalf("result %d level = %q, want %q", i, run.Results[i].Level, want)
		}
	}

	// CWE tags inferred for known classes, absent for unknown.
	var sqliRule, unknownRule *sarifRule
	for i := range run.Tool.Driver.Rules {
		r := &run.Tool.Driver.Rules[i]
		switch r.Name {
		case "SQL注入":
			sqliRule = r
		case "某种未知问题":
			unknownRule = r
		}
	}
	if sqliRule == nil || sqliRule.Properties["cwe"] != "CWE-89" {
		t.Fatalf("sqli rule = %+v", sqliRule)
	}
	if sqliRule.DefaultConfiguration == nil || sqliRule.DefaultConfiguration.Level != "error" {
		t.Fatalf("sqli default level = %+v", sqliRule.DefaultConfiguration)
	}
	if sqliRule.Properties["security-severity"] != "9.0" {
		t.Fatalf("sqli security-severity = %v", sqliRule.Properties["security-severity"])
	}
	if unknownRule == nil {
		t.Fatal("unknown-class rule missing")
	}
	if _, ok := unknownRule.Properties["cwe"]; ok {
		t.Fatalf("unknown class got a guessed CWE: %+v", unknownRule.Properties)
	}

	// Locations: asset URL physical, IP:port physical, no-asset logical.
	loc0 := run.Results[0].Locations
	if len(loc0) != 1 || loc0[0].PhysicalLocation == nil ||
		loc0[0].PhysicalLocation.ArtifactLocation.URI != "https://example.com/login" {
		t.Fatalf("result 0 locations = %+v", loc0)
	}
	loc2 := run.Results[2].Locations
	if len(loc2) != 1 || loc2[0].PhysicalLocation == nil ||
		loc2[0].PhysicalLocation.ArtifactLocation.URI != "https://203.0.113.5:8443/" {
		t.Fatalf("result 2 locations = %+v", loc2)
	}
	loc3 := run.Results[3].Locations
	if len(loc3) != 1 || len(loc3[0].LogicalLocations) != 1 || loc3[0].PhysicalLocation != nil {
		t.Fatalf("result 3 locations = %+v", loc3)
	}

	// Verification labeling: reproduced stays, missing verdict is unverified.
	if run.Results[0].Properties["verification"] != "reproduced" ||
		run.Results[0].Properties["verified"] != true {
		t.Fatalf("result 0 properties = %+v", run.Results[0].Properties)
	}
	if run.Results[1].Properties["verification"] != "unverified" ||
		run.Results[1].Properties["verified"] != false {
		t.Fatalf("result 1 properties = %+v", run.Results[1].Properties)
	}
	if run.Results[0].Properties["finding_id"] != int64(1) ||
		run.Results[0].Properties["task_id"] != int64(7) ||
		run.Results[0].Properties["status"] != db.FindingConfirmed {
		t.Fatalf("result 0 reference properties = %+v", run.Results[0].Properties)
	}

	// Whole log must round-trip as JSON with the SARIF top-level keys.
	raw, err := json.Marshal(log)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"$schema", "version", "runs"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("missing top-level key %q in %s", key, raw)
		}
	}
}

func TestSARIFingerprintStability(t *testing.T) {
	fs, assets := sarifTestFindings()
	fp1 := sarifFingerprint(fs[0], assets)
	// Re-export with a different finding id / status must keep the fingerprint
	// so GitHub dedupes instead of reopening the alert.
	again := *fs[0]
	again.ID = 999
	again.Status = db.FindingResolved
	if fp2 := sarifFingerprint(&again, assets); fp1 != fp2 {
		t.Fatalf("fingerprint changed across exports: %q vs %q", fp1, fp2)
	}
	// Different title or asset must change it.
	other := *fs[0]
	other.Name = "另一个注入点"
	if sarifFingerprint(&other, assets) == fp1 {
		t.Fatal("fingerprint did not change with title")
	}
	if sarifFingerprint(fs[1], assets) == fp1 {
		t.Fatal("distinct findings share a fingerprint")
	}
}

func TestSARIFCWEInference(t *testing.T) {
	cases := map[string]int{
		"SQL注入":        89,
		"Stored XSS":   79,
		"SSRF 服务端请求伪造": 918,
		"越权访问 (IDOR)":  862,
		"CWE-502 反序列化": 502,
		"cwe-22 路径问题":  22,
		"某种未知问题":       0,
		"":             0,
		"归并漏洞":         0,
	}
	for class, want := range cases {
		if got := sarifCWEForClass(class); got != want {
			t.Fatalf("sarifCWEForClass(%q) = %d, want %d", class, got, want)
		}
	}
}

func TestSARIFMessageTruncation(t *testing.T) {
	long := strings.Repeat("证", 900)
	fs := []*db.DBFinding{{
		ID: 1, VulnClass: "信息泄露", Name: "长摘要", Severity: db.SeverityLow,
		Status: db.FindingPending, Summary: long, Report: long,
	}}
	log := buildSARIF(fs, nil, nil, "dev", time.Now())
	msg := log.Runs[0].Results[0].Message.Text
	if len([]rune(msg)) > 520 {
		t.Fatalf("message not truncated: %d runes", len([]rune(msg)))
	}
	raw, _ := json.Marshal(log)
	if strings.Contains(string(raw), strings.Repeat("证", 600)) {
		t.Fatal("report/summary body leaked into SARIF beyond truncation")
	}
}
