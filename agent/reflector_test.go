package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/harness"
)

func TestShouldReflect(t *testing.T) {
	zero := WriteCounts{}
	some := WriteCounts{Facts: 1}
	cases := []struct {
		name   string
		reason harness.TerminalReason
		writes WriteCounts
		human  string
		round  int
		want   bool
	}{
		{"completed zero writes", harness.ReasonCompleted, zero, "", 0, true},
		{"completed zero writes second round", harness.ReasonCompleted, zero, "", 1, true},
		{"completed with writes", harness.ReasonCompleted, some, "", 0, false},
		{"human message reply", harness.ReasonCompleted, zero, "查一下这个域名", 0, false},
		{"round limit reached", harness.ReasonCompleted, zero, "", maxReflectorRounds, false},
		{"round beyond limit", harness.ReasonCompleted, zero, "", maxReflectorRounds + 1, false},
		{"not completed", harness.ReasonMaxTurns, zero, "", 0, false},
		{"error reason", harness.ReasonTimeout, zero, "", 0, false},
	}
	for _, c := range cases {
		if got := shouldReflect(c.reason, c.writes, c.human, c.round); got != c.want {
			t.Errorf("%s: shouldReflect(%v, %+v, %q, %d) = %v, want %v",
				c.name, c.reason, c.writes, c.human, c.round, got, c.want)
		}
	}
}

func TestReflectorPrompt(t *testing.T) {
	for _, round := range []int{0, 1} {
		p := reflectorPrompt(round)
		for _, want := range []string{"【写回纠偏】", "record_fact", "insert_assets", "report_finding"} {
			if !strings.Contains(p, want) {
				t.Errorf("reflectorPrompt(%d) missing %q", round, want)
			}
		}
	}
	if strings.Contains(reflectorPrompt(0), "第") {
		t.Errorf("first-round prompt should not claim a repeat: %q", reflectorPrompt(0))
	}
	if !strings.Contains(reflectorPrompt(1), "第 2 次纠偏") {
		t.Errorf("second-round prompt should state the repeat: %q", reflectorPrompt(1))
	}
}
