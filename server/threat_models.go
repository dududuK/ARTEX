package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Read-only HTTP view of task threat models. Writes stay on the
// set/amend_threat_model tools so the required-section validation and
// overwrite protection cannot be bypassed from the UI.

type threatModelSummary struct {
	ID             int64     `json:"id"`
	TaskID         int64     `json:"task_id"`
	TargetKey      string    `json:"target_key"`
	Target         string    `json:"target"`
	Excerpt        string    `json:"excerpt"`
	AmendmentCount int       `json:"amendment_count"`
	Author         string    `json:"author"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// threatModelExcerpt flattens the first meaningful lines of the markdown
// body into a one-line preview for the list view.
func threatModelExcerpt(content string, maxRunes int) string {
	var parts []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(strings.TrimLeft(line, "#> -*"))
		if line == "" {
			continue
		}
		parts = append(parts, line)
		if len([]rune(strings.Join(parts, " "))) >= maxRunes {
			break
		}
	}
	excerpt := strings.Join(parts, " ")
	if r := []rune(excerpt); len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return excerpt
}

func summarizeThreatModel(m *db.ThreatModel) threatModelSummary {
	return threatModelSummary{
		ID:             m.ID,
		TaskID:         m.TaskID,
		TargetKey:      m.TargetKey,
		Target:         m.Target,
		Excerpt:        threatModelExcerpt(m.Content, 240),
		AmendmentCount: len(m.Amendments),
		Author:         m.Author,
		CreatedAt:      m.CreatedAt,
		UpdatedAt:      m.UpdatedAt,
	}
}

func (s *Server) threatModelTask(w http.ResponseWriter, r *http.Request) (int64, bool) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "无效任务 ID")
		return 0, false
	}
	var exists bool
	err := s.m.pg.QueryRowContext(r.Context(),
		`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID).Scan(&exists)
	if err != nil {
		writeErr(w, 500, err.Error())
		return 0, false
	}
	if !exists {
		writeErr(w, 404, "任务不存在")
		return 0, false
	}
	return taskID, true
}

func (s *Server) listThreatModels(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.threatModelTask(w, r)
	if !ok {
		return
	}
	models, err := s.m.pg.ListThreatModelsByTask(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]threatModelSummary, 0, len(models))
	for _, m := range models {
		out = append(out, summarizeThreatModel(m))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"items": out})
}

func (s *Server) getThreatModel(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.threatModelTask(w, r)
	if !ok {
		return
	}
	modelID, ok := pathInt(r, "modelID")
	if !ok || modelID <= 0 {
		writeErr(w, 400, "无效威胁模型 ID")
		return
	}
	m, err := s.m.pg.GetThreatModelByID(r.Context(), taskID, modelID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if m == nil {
		writeErr(w, 404, "威胁模型不存在或不属于该任务")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, m)
}
