package agent

import (
	"fmt"

	"github.com/Autumn-27/norma/harness"
)

// Reflector: write-back correction pass, design borrowed from PentAGI's
// reflector role (vxcontrol/pentagi, MIT) — no PentAGI code or prompt text
// is ported. PentAGI's reflector drags an agent that answered in plain text
// back into structured tool calls; ARTEX already re-runs thinking-only idle
// turns (server/engine.go steerHooks.Stop), but a worker that finishes
// normally (ReasonCompleted) with zero write-backs still had its intent
// marked done and its text conclusion lost. This pass closes that gap.
//
// Deliberate difference from PentAGI: the correction message is honestly
// labeled 【写回纠偏】 as a system correction. It never impersonates the
// operator/user.

// maxReflectorRounds bounds correction re-runs per worker execution. A
// worker that still writes nothing after this many prompts is left as-is;
// the engine's zero-write handling decides the intent's fate.
const maxReflectorRounds = 2

// shouldReflect reports whether a finished worker run needs a write-back
// correction round: it completed normally, persisted nothing, and was not
// answering a human message (a human chat reply may legitimately be pure
// text). round is the number of correction rounds already attempted.
func shouldReflect(reason harness.TerminalReason, writes WriteCounts, humanMessage string, round int) bool {
	return reason == harness.ReasonCompleted &&
		writes.Total() == 0 &&
		humanMessage == "" &&
		round < maxReflectorRounds
}

// reflectorPrompt is the correction turn sent on the same session. round is
// 0-based; later rounds say so, so the model knows text-only answers keep
// failing the gate.
func reflectorPrompt(round int) string {
	repeat := ""
	if round > 0 {
		repeat = fmt.Sprintf("这是第 %d 次纠偏，你上一轮纠偏后仍然没有写回。", round+1)
	}
	return "【写回纠偏】" + repeat + `你上一轮用纯文本结束了，但没有调用任何写回工具，结论没有落库，等于没产出。现在必须二选一，用工具完成，不要只回文本：

(a) 把结论用工具写回：事实和否定结论用 record_fact，资产用 insert_assets，确认漏洞用 report_finding；
(b) 若确实无结果，用 record_fact 记录一条否定结论：查了什么、为何无结果。

不要重复执行已经完成的测试。写回完成后直接结束。`
}
