package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Task-scoped shared threat models, distilled from Strix's threat_model
// tool design (usestrix/strix, Apache-2.0): one agent derives the model
// (attacker, trust boundaries, attack surface, severity calibration) and
// every other agent on the same task reads it back instead of re-deriving
// trust boundaries from scratch. Keyed by (task_id, target_key) where
// target_key is the normalized target identity computed by the tool layer,
// so the several spellings of one target converge on a single document.
// Amendments append corrections without rewriting the baseline.

var (
	ErrThreatModelExists   = errors.New("threat model already exists for this target")
	ErrThreatModelNotFound = errors.New("threat model not found for this target")
	ErrAmendmentLimit      = errors.New("threat model amendment limit reached")
)

// MaxThreatModelAmendments caps appended corrections per model (Strix: 40).
const MaxThreatModelAmendments = 40

type ThreatModelAmendment struct {
	Author    string    `json:"author"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
}

type ThreatModel struct {
	ID         int64                  `json:"id"`
	TaskID     int64                  `json:"task_id"`
	TargetKey  string                 `json:"target_key"`
	Target     string                 `json:"target"`
	Content    string                 `json:"content,omitempty"`
	Amendments []ThreatModelAmendment `json:"amendments,omitempty"`
	Author     string                 `json:"author"`
	CreatedAt  time.Time              `json:"created_at"`
	UpdatedAt  time.Time              `json:"updated_at"`
}

const threatModelCols = `id, task_id, target_key, target, content, amendments, author, created_at, updated_at`

func scanThreatModel(row interface{ Scan(...any) error }) (*ThreatModel, error) {
	m := &ThreatModel{}
	var raw []byte
	err := row.Scan(&m.ID, &m.TaskID, &m.TargetKey, &m.Target, &m.Content, &raw, &m.Author, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m.Amendments)
	}
	if m.Amendments == nil {
		m.Amendments = []ThreatModelAmendment{}
	}
	return m, nil
}

// resolveTaskID returns the authoritative task id for this store: the
// caller-supplied id when known, else the task owning this exploration.
func (s *ExplorationStore) resolveTaskID(ctx context.Context, taskID int64) (int64, error) {
	if taskID > 0 {
		return taskID, nil
	}
	err := s.db.QueryRowContext(ctx, `SELECT id FROM tasks WHERE exploration_id=$1`, s.expID).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrThreatModelNotFound
	}
	return taskID, err
}

// GetThreatModel returns the model for (task, targetKey), or nil if absent.
func (s *ExplorationStore) GetThreatModel(ctx context.Context, taskID int64, targetKey string) (*ThreatModel, error) {
	taskID, err := s.resolveTaskID(ctx, taskID)
	if err != nil {
		return nil, err
	}
	return scanThreatModel(s.db.QueryRowContext(ctx,
		`SELECT `+threatModelCols+` FROM task_threat_models WHERE task_id=$1 AND target_key=$2`, taskID, targetKey))
}

// ListThreatModels returns every model on the task, oldest first. Content
// is included; the tool layer decides how much to surface.
func (s *ExplorationStore) ListThreatModels(ctx context.Context, taskID int64) ([]*ThreatModel, error) {
	taskID, err := s.resolveTaskID(ctx, taskID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+threatModelCols+` FROM task_threat_models WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ThreatModel
	for rows.Next() {
		m, err := scanThreatModel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SetThreatModel inserts a new baseline. Without replace, an existing model
// for the same target yields ErrThreatModelExists (parallel workers must
// amend, not silently overwrite each other's baseline). With replace, the
// content/author are overwritten and amendments reset.
func (s *ExplorationStore) SetThreatModel(ctx context.Context, taskID int64, targetKey, target, content, author string, replace bool) (*ThreatModel, error) {
	taskID, err := s.resolveTaskID(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if replace {
		return scanThreatModel(s.db.QueryRowContext(ctx, `
			INSERT INTO task_threat_models(task_id, target_key, target, content, author)
			VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (task_id, target_key) DO UPDATE
			SET target=EXCLUDED.target, content=EXCLUDED.content, amendments='[]',
			    author=EXCLUDED.author, updated_at=now()
			RETURNING `+threatModelCols, taskID, targetKey, target, content, author))
	}
	m, err := scanThreatModel(s.db.QueryRowContext(ctx, `
		INSERT INTO task_threat_models(task_id, target_key, target, content, author)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (task_id, target_key) DO NOTHING
		RETURNING `+threatModelCols, taskID, targetKey, target, content, author))
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, ErrThreatModelExists
	}
	return m, nil
}

// AmendThreatModel appends one correction under a row lock so concurrent
// amendments cannot lose each other or slip past the cap.
func (s *ExplorationStore) AmendThreatModel(ctx context.Context, taskID int64, targetKey, author, text string) (*ThreatModel, error) {
	taskID, err := s.resolveTaskID(ctx, taskID)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	m, err := scanThreatModel(tx.QueryRowContext(ctx,
		`SELECT `+threatModelCols+` FROM task_threat_models WHERE task_id=$1 AND target_key=$2 FOR UPDATE`, taskID, targetKey))
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, ErrThreatModelNotFound
	}
	if len(m.Amendments) >= MaxThreatModelAmendments {
		return nil, ErrAmendmentLimit
	}
	m.Amendments = append(m.Amendments, ThreatModelAmendment{Author: author, Text: text, CreatedAt: time.Now().UTC()})
	raw, err := json.Marshal(m.Amendments)
	if err != nil {
		return nil, err
	}
	updated, err := scanThreatModel(tx.QueryRowContext(ctx, `
		UPDATE task_threat_models SET amendments=$3, updated_at=now()
		WHERE task_id=$1 AND target_key=$2
		RETURNING `+threatModelCols, taskID, targetKey, raw))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

// ListThreatModelsByTask returns every model on the task, oldest first,
// for the read-only HTTP API (no exploration context needed).
func (d *DB) ListThreatModelsByTask(ctx context.Context, taskID int64) ([]*ThreatModel, error) {
	rows, err := d.QueryContext(ctx,
		`SELECT `+threatModelCols+` FROM task_threat_models WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ThreatModel{}
	for rows.Next() {
		m, err := scanThreatModel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetThreatModelByID returns one model scoped to its task, or nil if the
// model does not exist or belongs to another task.
func (d *DB) GetThreatModelByID(ctx context.Context, taskID, modelID int64) (*ThreatModel, error) {
	return scanThreatModel(d.QueryRowContext(ctx,
		`SELECT `+threatModelCols+` FROM task_threat_models WHERE task_id=$1 AND id=$2`, taskID, modelID))
}
