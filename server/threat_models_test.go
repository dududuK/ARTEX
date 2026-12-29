package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestThreatModelExcerpt(t *testing.T) {
	content := "# Overview\n\nAttacker is unauthenticated internet user.\n## Trust Boundaries\n- CDN edge\n"
	got := threatModelExcerpt(content, 240)
	if !strings.Contains(got, "Overview") || !strings.Contains(got, "unauthenticated") {
		t.Fatalf("excerpt = %q", got)
	}
	if strings.Contains(got, "#") || strings.Contains(got, "\n") {
		t.Fatalf("excerpt not flattened: %q", got)
	}
	long := threatModelExcerpt(strings.Repeat("威", 500), 240)
	if r := []rune(long); len(r) != 241 || !strings.HasSuffix(long, "…") {
		t.Fatalf("truncated excerpt runes = %d", len(r))
	}
	if got := threatModelExcerpt("\n\n  \n", 240); got != "" {
		t.Fatalf("empty excerpt = %q", got)
	}
}

func TestSummarizeThreatModel(t *testing.T) {
	now := time.Now()
	m := &db.ThreatModel{
		ID: 7, TaskID: 3, TargetKey: "https://example.com:443", Target: "https://example.com",
		Content: "# Overview\nbody", Author: "planner", CreatedAt: now, UpdatedAt: now,
		Amendments: []db.ThreatModelAmendment{{Author: "worker-1", Text: "correction", CreatedAt: now}},
	}
	s := summarizeThreatModel(m)
	if s.ID != 7 || s.AmendmentCount != 1 || s.Author != "planner" || s.Excerpt == "" {
		t.Fatalf("summary = %+v", s)
	}
}

func TestThreatModelHandlersRejectBadIDs(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		handler http.HandlerFunc
		path    string
		values  map[string]string
	}{
		{s.listThreatModels, "/api/tasks/abc/threat-models", map[string]string{"id": "abc"}},
		{s.listThreatModels, "/api/tasks/0/threat-models", map[string]string{"id": "0"}},
		{s.getThreatModel, "/api/tasks/-1/threat-models/2", map[string]string{"id": "-1", "modelID": "2"}},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		for k, v := range tc.values {
			req.SetPathValue(k, v)
		}
		rec := httptest.NewRecorder()
		tc.handler(rec, req)
		if rec.Code != 400 {
			t.Fatalf("%s: status = %d, want 400", tc.path, rec.Code)
		}
	}
}
