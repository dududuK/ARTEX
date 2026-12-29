package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func runVerifyTool(t *testing.T, tool actool.CoreTool, in map[string]any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(in)
	res, err := tool.Call(context.Background(), raw, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("%s call: %v", tool.Name(), err)
	}
	text := ""
	for _, b := range res.Content {
		text += b.Text
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s result not JSON: %v (%s)", tool.Name(), err, text)
	}
	return out
}

func verdictOf(t *testing.T, out map[string]any) string {
	t.Helper()
	v, _ := out["verdict"].(string)
	if v == "" {
		t.Fatalf("no verdict in %v", out)
	}
	return v
}

func TestVerifySQLi(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") {
			fmt.Fprint(w, "You have an error in your SQL syntax; check the manual")
			return
		}
		fmt.Fprint(w, "user record 1")
	}))
	defer vuln.Close()
	out := runVerifyTool(t, ts.verifySQLi(), map[string]any{"url": vuln.URL + "/item", "param": "id"})
	if got := verdictOf(t, out); got != "confirmed" {
		t.Fatalf("vuln verdict = %s, want confirmed (%v)", got, out)
	}

	fixed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "user record 1")
	}))
	defer fixed.Close()
	out = runVerifyTool(t, ts.verifySQLi(), map[string]any{"url": fixed.URL + "/item", "param": "id"})
	if got := verdictOf(t, out); got != "not_confirmed" {
		t.Fatalf("fixed verdict = %s, want not_confirmed", got)
	}
}

func TestVerifySSTI(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	exprRe := regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}`)
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if m := exprRe.FindStringSubmatch(name); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			fmt.Fprintf(w, "hello %d", a*b)
			return
		}
		fmt.Fprintf(w, "hello %s", name)
	}))
	defer vuln.Close()
	out := runVerifyTool(t, ts.verifySSTI(), map[string]any{"url": vuln.URL + "/greet", "param": "name"})
	if got := verdictOf(t, out); got != "confirmed" {
		t.Fatalf("vuln verdict = %s, want confirmed (%v)", got, out)
	}

	fixed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", r.URL.Query().Get("name"))
	}))
	defer fixed.Close()
	out = runVerifyTool(t, ts.verifySSTI(), map[string]any{"url": fixed.URL + "/greet", "param": "name"})
	if got := verdictOf(t, out); got != "not_confirmed" {
		t.Fatalf("fixed verdict = %s, want not_confirmed", got)
	}
}

func TestVerifyPathTraversal(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file := r.URL.Query().Get("file")
		if strings.Contains(file, "etc/passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
			return
		}
		fmt.Fprint(w, "<html>index</html>")
	}))
	defer vuln.Close()
	out := runVerifyTool(t, ts.verifyPathTraversal(), map[string]any{"url": vuln.URL + "/read", "param": "file"})
	if got := verdictOf(t, out); got != "confirmed" {
		t.Fatalf("vuln verdict = %s, want confirmed (%v)", got, out)
	}

	fixed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("file"), "..") {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "<html>index</html>")
	}))
	defer fixed.Close()
	out = runVerifyTool(t, ts.verifyPathTraversal(), map[string]any{"url": fixed.URL + "/read", "param": "file"})
	if got := verdictOf(t, out); got != "not_confirmed" {
		t.Fatalf("fixed verdict = %s, want not_confirmed", got)
	}
}

func TestVerifyXXE(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	entityRe := regexp.MustCompile(`<!ENTITY xxe (?:SYSTEM "([^"]+)"|"([^"]+)")>`)
	handler := func(external bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			body := make([]byte, 4096)
			n, _ := r.Body.Read(body)
			m := entityRe.FindSubmatch(body[:n])
			if m == nil {
				fmt.Fprint(w, "<root/>")
				return
			}
			if len(m[2]) > 0 { // benign internal entity
				fmt.Fprintf(w, "<root>%s</root>", m[2])
				return
			}
			if external && string(m[1]) == "file:///etc/passwd" {
				fmt.Fprint(w, "<root>root:x:0:0:root:/root:/bin/bash</root>")
				return
			}
			fmt.Fprint(w, "<root></root>")
		}
	}
	vuln := httptest.NewServer(handler(true))
	defer vuln.Close()
	out := runVerifyTool(t, ts.verifyXXE(), map[string]any{"url": vuln.URL + "/xml"})
	if got := verdictOf(t, out); got != "confirmed" {
		t.Fatalf("vuln verdict = %s, want confirmed (%v)", got, out)
	}

	fixed := httptest.NewServer(handler(false))
	defer fixed.Close()
	out = runVerifyTool(t, ts.verifyXXE(), map[string]any{"url": fixed.URL + "/xml"})
	if got := verdictOf(t, out); got != "not_confirmed" {
		t.Fatalf("fixed verdict = %s, want not_confirmed", got)
	}
}

func TestVerifyAuthBypass(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	// Vulnerable: canonical /admin denied, /admin/ (trailing slash) allowed.
	// Note: httptest mux not used; handler sees raw path. Go's server
	// cleans .. but preserves case, trailing slash and semicolons.
	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/" {
			fmt.Fprint(w, "<html>admin dashboard: user management, system settings, audit logs</html>")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "login required")
	}))
	defer vuln.Close()
	out := runVerifyTool(t, ts.verifyAuthBypass(), map[string]any{"url": vuln.URL + "/admin"})
	if got := verdictOf(t, out); got != "confirmed" {
		t.Fatalf("vuln verdict = %s, want confirmed (%v)", got, out)
	}

	fixed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "forbidden")
	}))
	defer fixed.Close()
	out = runVerifyTool(t, ts.verifyAuthBypass(), map[string]any{"url": fixed.URL + "/admin"})
	if got := verdictOf(t, out); got != "not_confirmed" {
		t.Fatalf("fixed verdict = %s, want not_confirmed", got)
	}

	// Baseline itself reachable → inconclusive, never confirmed.
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>public page</html>")
	}))
	defer open.Close()
	out = runVerifyTool(t, ts.verifyAuthBypass(), map[string]any{"url": open.URL + "/admin"})
	if got := verdictOf(t, out); got != "inconclusive" {
		t.Fatalf("open baseline verdict = %s, want inconclusive", got)
	}
}
