package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Upstream issue #319: transparent gateway + enable_icc=false injected an
// unreachable explicit proxy into every Bash exec, and an explicitly empty
// ARTEX_SANDBOX_PROXY_URL was overridden by auto-detection.

func proxyTestManager(t *testing.T, proxyURL string, transparent bool) *Manager {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("test-ca"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Manager{cfg: Config{
		Mode:               ModeDocker,
		ProxyURL:           proxyURL,
		CACertPath:         ca,
		TransparentGateway: transparent,
	}}
}

func envHas(env []string, prefix string) bool {
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return true
		}
	}
	return false
}

func TestProxyEnvSemantics(t *testing.T) {
	const explicit = "http://172.30.0.1:8788"
	cases := []struct {
		name        string
		proxyURL    string
		transparent bool
		wantProxy   bool
	}{
		{"empty disabled", "", false, false},
		{"none disabled", "none", false, false},
		{"off disabled case-insensitive", "OFF", false, false},
		{"auto unresolved injects nothing", "auto", false, false},
		{"explicit injected", explicit, false, true},
		{"empty transparent", "", true, false},
		{"none transparent", "none", true, false},
		{"auto transparent", "auto", true, false},
		{"explicit suppressed by transparent", explicit, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := proxyTestManager(t, tc.proxyURL, tc.transparent)
			env := m.ProxyEnv(true)
			if got := envHas(env, "HTTP_PROXY="); got != tc.wantProxy {
				t.Errorf("HTTP_PROXY present = %v, want %v (env=%v)", got, tc.wantProxy, env)
			}
			if got := envHas(env, "NODE_USE_ENV_PROXY="); got != tc.wantProxy {
				t.Errorf("NODE_USE_ENV_PROXY present = %v, want %v", got, tc.wantProxy)
			}
			// CA trust variables survive every mode: the transparent
			// gateway still MITMs, so tools must trust its CA.
			for _, k := range []string{"SSL_CERT_FILE=", "CURL_CA_BUNDLE=", "REQUESTS_CA_BUNDLE=", "GIT_SSL_CAINFO=", "NODE_EXTRA_CA_CERTS="} {
				if !envHas(env, k) {
					t.Errorf("missing CA var %s (env=%v)", k, env)
				}
			}
			wantEffective := ""
			if tc.wantProxy {
				wantEffective = explicit
			}
			if got := m.EffectiveProxyURL(); got != wantEffective {
				t.Errorf("EffectiveProxyURL() = %q, want %q", got, wantEffective)
			}
		})
	}
}

func TestProxyEnvWithURLSuppressedInTransparentMode(t *testing.T) {
	// Even a caller passing a concrete (context-tagged) URL must not get
	// proxy variables back in transparent mode.
	m := proxyTestManager(t, "http://172.30.0.2:8788", true)
	env := m.ProxyEnvWithURL("http://user:pass@172.30.0.2:8788")
	if envHas(env, "HTTP_PROXY=") || envHas(env, "ALL_PROXY=") {
		t.Errorf("transparent mode leaked proxy vars: %v", env)
	}
	if !envHas(env, "SSL_CERT_FILE=") {
		t.Errorf("transparent mode lost CA vars: %v", env)
	}
}

func TestResolveAutoProxyHostPrefersGateway(t *testing.T) {
	if got := resolveAutoProxyHost("172.30.0.1", "172.30.0.2"); got != "172.30.0.1" {
		t.Errorf("gateway must win under enable_icc=false, got %q", got)
	}
	if got := resolveAutoProxyHost("", "172.30.0.2"); got != "172.30.0.2" {
		t.Errorf("fallback to local IP, got %q", got)
	}
	if got := resolveAutoProxyHost("", ""); got != "" {
		t.Errorf("no host known, got %q", got)
	}
}

func TestRecordNetworkCIDRsProxyResolution(t *testing.T) {
	info := func() *dockerNetworkInspect {
		n := &dockerNetworkInspect{}
		n.IPAM.Config = append(n.IPAM.Config, struct {
			Subnet  string `json:"Subnet"`
			Gateway string `json:"Gateway"`
		}{Subnet: "172.30.0.0/16", Gateway: "172.30.0.1"})
		return n
	}
	cases := []struct {
		name       string
		proxyURL   string
		wantStored string
	}{
		{"auto resolves to gateway", "auto", "http://172.30.0.1:8788"},
		{"empty stays disabled", "", ""},
		{"none stays disabled", "none", "none"},
		{"off stays disabled", "off", "off"},
		{"explicit untouched", "http://10.0.0.9:3128", "http://10.0.0.9:3128"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &Manager{cfg: Config{Mode: ModeDocker, ProxyURL: tc.proxyURL}}
			m.recordNetworkCIDRs(info())
			if got := m.Config().ProxyURL; got != tc.wantStored {
				t.Errorf("stored ProxyURL = %q, want %q", got, tc.wantStored)
			}
		})
	}
}

func TestSetProxyConfigCanDisable(t *testing.T) {
	m := proxyTestManager(t, "http://172.30.0.1:8788", false)
	m.SetProxyConfig("none", "")
	if got := m.EffectiveProxyURL(); got != "" {
		t.Errorf("after SetProxyConfig(none), EffectiveProxyURL = %q", got)
	}
	m.SetProxyConfig("http://10.0.0.9:3128", "")
	if got := m.EffectiveProxyURL(); got != "http://10.0.0.9:3128" {
		t.Errorf("after SetProxyConfig(url), EffectiveProxyURL = %q", got)
	}
}
