package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"binaryscan.local/backend/internal/alertpolicy"
	"binaryscan.local/backend/internal/identity"
	"github.com/gin-gonic/gin"
)

type alertPolicy struct {
	ID         string                 `json:"id"`
	Version    uint32                 `json:"version"`
	Name       string                 `json:"name"`
	Enabled    bool                   `json:"enabled"`
	Definition alertpolicy.Definition `json:"definition"`
	UpdatedAt  time.Time              `json:"updatedAt"`
}

type alertPolicyInput struct {
	Version    uint32                 `json:"version"`
	Name       string                 `json:"name"`
	Enabled    bool                   `json:"enabled"`
	Definition alertpolicy.Definition `json:"definition"`
}

func (s *taskService) listAlertPolicies(c *gin.Context) {
	rows, err := s.db.QueryContext(c, `SELECT p.id, v.version, v.name, v.enabled, v.definition, v.created_at
		FROM alert_policies p JOIN alert_policy_versions v ON v.policy_id = p.id AND v.version = p.current_version
		WHERE p.owner_id = ? ORDER BY v.created_at DESC, p.id LIMIT 50`, mustCurrentUser(c).ID)
	if err != nil {
		alertError(c, err)
		return
	}
	defer rows.Close()
	items := make([]alertPolicy, 0)
	for rows.Next() {
		var item alertPolicy
		var body []byte
		if err := rows.Scan(&item.ID, &item.Version, &item.Name, &item.Enabled, &body, &item.UpdatedAt); err != nil {
			alertError(c, err)
			return
		}
		if err := json.Unmarshal(body, &item.Definition); err != nil {
			alertError(c, err)
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		alertError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *taskService) saveAlertPolicy(c *gin.Context) {
	user := mustCurrentUser(c)
	if user.MustChangePassword {
		c.JSON(http.StatusForbidden, gin.H{"error": "password_change_required"})
		return
	}
	var input alertPolicyInput
	if !decodeAlertInput(c, &input) {
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	if !validUploadText(input.Name, 120) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_alert_policy_name"})
		return
	}
	if err := alertpolicy.Validate(input.Definition); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_alert_definition", "message": err.Error()})
		return
	}
	raw, err := json.Marshal(input.Definition)
	if err != nil {
		alertError(c, err)
		return
	}

	tx, err := s.db.BeginTx(c, nil)
	if err != nil {
		alertError(c, err)
		return
	}
	defer tx.Rollback()
	id := c.Param("policyID")
	action := "alert.policy.update"
	status := http.StatusOK
	var version uint32
	if id == "" {
		var owner uint64
		if err := tx.QueryRowContext(c, `SELECT id FROM users WHERE id = ? FOR UPDATE`, user.ID).Scan(&owner); err != nil {
			alertError(c, err)
			return
		}
		var count int
		if err := tx.QueryRowContext(c, `SELECT COUNT(*) FROM alert_policies WHERE owner_id = ?`, owner).Scan(&count); err != nil {
			alertError(c, err)
			return
		}
		if count >= 50 {
			c.JSON(http.StatusConflict, gin.H{"error": "alert_policy_limit"})
			return
		}
		id, err = identity.UUID()
		if err != nil {
			alertError(c, err)
			return
		}
		version, action, status = 1, "alert.policy.create", http.StatusCreated
		if _, err := tx.ExecContext(c, `INSERT INTO alert_policies (id, owner_id, current_version) VALUES (?, ?, 1)`, id, owner); err != nil {
			alertError(c, err)
			return
		}
	} else {
		if !canonicalUUID(id) {
			c.JSON(http.StatusNotFound, gin.H{"error": "alert_policy_not_found"})
			return
		}
		err := tx.QueryRowContext(c, `SELECT current_version FROM alert_policies WHERE id = ? AND owner_id = ? FOR UPDATE`, id, user.ID).Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "alert_policy_not_found"})
			return
		}
		if err != nil {
			alertError(c, err)
			return
		}
		if input.Version != version {
			c.JSON(http.StatusConflict, gin.H{"error": "alert_policy_version_conflict"})
			return
		}
		version++
		if _, err := tx.ExecContext(c, `UPDATE alert_policies SET current_version = ? WHERE id = ?`, version, id); err != nil {
			alertError(c, err)
			return
		}
	}
	if _, err := tx.ExecContext(c, `INSERT INTO alert_policy_versions (policy_id, version, name, enabled, definition)
		VALUES (?, ?, ?, ?, ?)`, id, version, input.Name, input.Enabled, raw); err != nil {
		alertError(c, err)
		return
	}
	if _, err := tx.ExecContext(c, `INSERT INTO audit_logs (actor_user_id, action, object_type, object_id,
		request_id, client_ip, outcome, details)
		VALUES (?, ?, 'alert_policy', ?, ?, ?, 'success', JSON_OBJECT('version', ?, 'enabled', ?))`,
		user.ID, action, id, c.GetString("requestID"), c.ClientIP(), version, input.Enabled); err != nil {
		alertError(c, err)
		return
	}
	if err := tx.Commit(); err != nil {
		alertError(c, err)
		return
	}
	c.JSON(status, gin.H{"id": id, "version": version})
}

func (s *taskService) previewAlertPolicy(c *gin.Context) {
	var input struct {
		TaskID     string                 `json:"taskId"`
		Definition alertpolicy.Definition `json:"definition"`
	}
	if !decodeAlertInput(c, &input) {
		return
	}
	if !canonicalUUID(input.TaskID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_alert_task"})
		return
	}
	if err := alertpolicy.Validate(input.Definition); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_alert_definition", "message": err.Error()})
		return
	}
	tx, err := s.db.BeginTx(c, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		alertError(c, err)
		return
	}
	defer tx.Rollback()
	var cutoff time.Time
	err = tx.QueryRowContext(c, `SELECT UTC_TIMESTAMP(6) FROM tasks
		WHERE id = ? AND created_by = ? AND deleted_at IS NULL`, input.TaskID, mustCurrentUser(c).ID).Scan(&cutoff)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "alert_task_not_found"})
		return
	}
	if err != nil {
		alertError(c, err)
		return
	}
	data, err := loadAlertDataset(c, tx, input.TaskID, cutoff)
	if err != nil {
		alertError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"evaluation": alertpolicy.Evaluate(input.Definition, data)})
}

func (s *taskService) listAlerts(c *gin.Context) {
	state := c.DefaultQuery("state", "matched")
	switch state {
	case "matched", "no_match", "insufficient_data":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_alert_state"})
		return
	}
	beforeRaw := c.DefaultQuery("before", "0")
	before, err := strconv.ParseUint(beforeRaw, 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_alert_cursor"})
		return
	}
	rows, err := s.db.QueryContext(c, `SELECT CAST(e.id AS CHAR), e.run_id, r.task_id, t.display_name,
		e.policy_id, e.policy_version, v.name, e.evaluation, e.created_at, e.acknowledged_at
		FROM alert_evaluations e
		JOIN alert_policies p ON p.id = e.policy_id AND p.owner_id = ?
		JOIN alert_policy_versions v ON v.policy_id = p.id AND v.version = e.policy_version
		JOIN runs r ON r.id = e.run_id JOIN tasks t ON t.id = r.task_id AND t.deleted_at IS NULL AND t.created_by = p.owner_id
		WHERE e.state = ? AND (? = 0 OR e.id < ?) ORDER BY e.id DESC LIMIT 51`, mustCurrentUser(c).ID, state, before, before)
	if err != nil {
		alertError(c, err)
		return
	}
	defer rows.Close()
	type record struct {
		ID             string          `json:"id"`
		RunID          string          `json:"runId"`
		TaskID         string          `json:"taskId"`
		TaskName       string          `json:"taskName"`
		PolicyID       string          `json:"policyId"`
		PolicyVersion  uint32          `json:"policyVersion"`
		PolicyName     string          `json:"policyName"`
		Evaluation     json.RawMessage `json:"evaluation"`
		CreatedAt      time.Time       `json:"createdAt"`
		AcknowledgedAt *time.Time      `json:"acknowledgedAt,omitempty"`
	}
	items := make([]record, 0)
	cursor := ""
	for rows.Next() {
		if len(items) == 50 {
			cursor = items[len(items)-1].ID
			break
		}
		var item record
		var evaluation []byte
		if err := rows.Scan(&item.ID, &item.RunID, &item.TaskID, &item.TaskName, &item.PolicyID,
			&item.PolicyVersion, &item.PolicyName, &evaluation, &item.CreatedAt, &item.AcknowledgedAt); err != nil {
			alertError(c, err)
			return
		}
		item.Evaluation = evaluation
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		alertError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "nextCursor": cursor})
}

func (s *taskService) acknowledgeAlert(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("alertID"), 10, 64)
	if err != nil || id == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_alert_id"})
		return
	}
	if _, err := s.db.ExecContext(c, `UPDATE alert_evaluations e JOIN alert_policies p ON p.id = e.policy_id
		SET e.acknowledged_at = COALESCE(e.acknowledged_at, UTC_TIMESTAMP(6))
		WHERE e.id = ? AND p.owner_id = ? AND e.state = 'matched'`, id, mustCurrentUser(c).ID); err != nil {
		alertError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func decodeAlertInput(c *gin.Context, target any) bool {
	reader := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 32<<10))
	reader.DisallowUnknownFields()
	if err := reader.Decode(target); err != nil || reader.Decode(&struct{}{}) != io.EOF {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_alert_request"})
		return false
	}
	return true
}

func alertError(c *gin.Context, err error) {
	slog.Error("alert request failed", "request_id", c.GetString("requestID"), "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "alert_service_unavailable"})
}

func (s *Server) EvaluatePublishedAlerts(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		for range 20 {
			workCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			processed, err := s.tasks.evaluateNextAlertEvent(workCtx)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Warn("alert evaluation will retry", "error", err)
			}
			if err != nil || !processed {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *taskService) evaluateNextAlertEvent(ctx context.Context) (bool, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var run, taskID string
	var owner uint64
	var cutoff time.Time
	var deleted bool
	err = tx.QueryRowContext(ctx, `SELECT e.run_id, r.task_id, t.created_by, e.created_at, t.deleted_at IS NOT NULL
		FROM alert_events e JOIN runs r ON r.id = e.run_id JOIN tasks t ON t.id = r.task_id
		WHERE e.evaluated_at IS NULL ORDER BY e.created_at, e.run_id LIMIT 1 FOR UPDATE OF e SKIP LOCKED`).
		Scan(&run, &taskID, &owner, &cutoff, &deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	if !deleted {
		policies, err := loadPublishedAlertPolicies(ctx, tx, owner, cutoff)
		if err != nil {
			return false, err
		}
		if len(policies) > 0 {
			data, err := loadAlertDataset(ctx, tx, taskID, cutoff)
			if err != nil {
				return false, err
			}
			for _, policy := range policies {
				evaluation := alertpolicy.Evaluate(policy.Definition, data)
				payload, err := json.Marshal(evaluation)
				if err != nil {
					return false, err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO alert_evaluations (run_id, policy_id, policy_version, state, evaluation)
					VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE id = alert_evaluations.id`,
					run, policy.ID, policy.Version, evaluation.State, payload); err != nil {
					return false, err
				}
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE alert_events SET evaluated_at = UTC_TIMESTAMP(6) WHERE run_id = ?`, run); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func loadPublishedAlertPolicies(ctx context.Context, tx *sql.Tx, owner uint64, cutoff time.Time) ([]alertPolicy, error) {
	rows, err := tx.QueryContext(ctx, `SELECT p.id, v.version, v.definition
		FROM alert_policies p JOIN alert_policy_versions v ON v.policy_id = p.id
		WHERE p.owner_id = ? AND v.enabled = TRUE AND v.version = (
			SELECT MAX(history.version) FROM alert_policy_versions history
			WHERE history.policy_id = p.id AND history.created_at <= ?)
		ORDER BY p.id`, owner, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []alertPolicy
	for rows.Next() {
		var item alertPolicy
		var raw []byte
		if err := rows.Scan(&item.ID, &item.Version, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &item.Definition); err != nil {
			return nil, err
		}
		if err := alertpolicy.Validate(item.Definition); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
