package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"binaryscan.local/backend/internal/comparison"
	"binaryscan.local/backend/internal/identity"
	"binaryscan.local/backend/internal/job"

	"github.com/gin-gonic/gin"
)

const comparisonEligible = `t.deleted_at IS NULL AND t.created_by = ?
	AND t.status = 'ready' AND t.analysis_mode = 'binary'
	AND b.state = 'ready' AND b.deleted_at IS NULL AND b.size_bytes BETWEEN 1 AND ?`

type comparisonCandidate struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	SizeBytes   int64  `json:"sizeBytes"`
}

type comparisonRun struct {
	ID            string          `json:"id"`
	TargetTaskID  string          `json:"targetTaskId"`
	TargetName    string          `json:"targetName"`
	Status        string          `json:"status"`
	CreatedAt     time.Time       `json:"createdAt"`
	ErrorCode     string          `json:"errorCode,omitempty"`
	Result        json.RawMessage `json:"result,omitempty"`
	BatchID       string          `json:"batchId,omitempty"`
	BatchPosition int             `json:"batchPosition,omitempty"`
	BatchSize     int             `json:"batchSize,omitempty"`
}

func (s *taskService) listComparisonCandidates(c *gin.Context) {
	taskID, user := c.Param("taskID"), mustCurrentUser(c)
	search := strings.TrimSpace(c.Query("q"))
	if !canonicalUUID(taskID) || len(search) > 512 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_comparison_request"})
		return
	}
	var exists bool
	if err := s.db.QueryRowContext(c, `SELECT EXISTS(SELECT 1 FROM tasks t JOIN blobs b ON b.id = t.blob_id
		WHERE t.id = ? AND `+comparisonEligible+`)`, taskID, user.ID, comparison.MaxInputBytes).Scan(&exists); err != nil {
		s.comparisonError(c, err)
		return
	}
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "comparison_source_unavailable"})
		return
	}
	rows, err := s.db.QueryContext(c, `SELECT t.id, t.display_name, b.size_bytes
		FROM tasks t JOIN blobs b ON b.id = t.blob_id
		WHERE t.id <> ? AND `+comparisonEligible+` AND LOCATE(?, t.display_name) > 0
		ORDER BY t.created_at DESC, t.id DESC LIMIT 30`,
		taskID, user.ID, comparison.MaxInputBytes, search)
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	defer rows.Close()
	items := make([]comparisonCandidate, 0)
	for rows.Next() {
		var item comparisonCandidate
		if err := rows.Scan(&item.ID, &item.DisplayName, &item.SizeBytes); err != nil {
			s.comparisonError(c, err)
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		s.comparisonError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *taskService) listComparisons(c *gin.Context) {
	taskID, user := c.Param("taskID"), mustCurrentUser(c)
	if !canonicalUUID(taskID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_comparison_request"})
		return
	}
	rows, err := s.db.QueryContext(c, `SELECT r.id, c.target_task_id, c.target_name, r.status,
		r.created_at, COALESCE(r.error_code, ''), c.result, COALESCE(batch.batch_id, ''),
		COALESCE(batch.position + 1, 0), (SELECT COUNT(*) FROM binary_comparison_batch_runs member
			WHERE member.batch_id = batch.batch_id)
		FROM binary_comparisons c JOIN runs r ON r.id = c.run_id
		LEFT JOIN binary_comparison_batch_runs batch ON batch.run_id = r.id
		JOIN tasks t ON t.id = r.task_id AND t.deleted_at IS NULL
		WHERE t.id = ? AND t.created_by = ? AND r.created_by = ?
		ORDER BY r.created_at DESC, r.id DESC LIMIT 30`, taskID, user.ID, user.ID)
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	defer rows.Close()
	items := make([]comparisonRun, 0)
	for rows.Next() {
		var item comparisonRun
		var result []byte
		if err := rows.Scan(&item.ID, &item.TargetTaskID, &item.TargetName, &item.Status,
			&item.CreatedAt, &item.ErrorCode, &result, &item.BatchID, &item.BatchPosition, &item.BatchSize); err != nil {
			s.comparisonError(c, err)
			return
		}
		item.Result = result
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		s.comparisonError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *taskService) queueComparison(c *gin.Context) {
	taskID, user := c.Param("taskID"), mustCurrentUser(c)
	key := strings.TrimSpace(c.GetHeader("Idempotency-Key"))
	if !validIdempotencyKey(key) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "idempotency_key_required"})
		return
	}
	var request struct {
		TargetTaskID  string   `json:"targetTaskId"`
		TargetTaskIDs []string `json:"targetTaskIds"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	if err := c.ShouldBindJSON(&request); err != nil || !canonicalUUID(taskID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_comparison_request"})
		return
	}
	if request.TargetTaskID == "" && request.TargetTaskIDs != nil {
		s.queueComparisonBatch(c, taskID, user.ID, key, request.TargetTaskIDs)
		return
	}
	if request.TargetTaskIDs != nil || !canonicalUUID(request.TargetTaskID) || taskID == request.TargetTaskID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_comparison_request"})
		return
	}
	tx, err := s.db.BeginTx(c, nil)
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	defer tx.Rollback()

	// Lock both tasks in primary-key order so that deletion and reverse
	// comparisons serialize with the same work. Keep the target blob referenced
	// until its comparison history is removed with the source task.
	rows, err := tx.QueryContext(c, `SELECT t.id, t.display_name, b.id FROM tasks t
		JOIN blobs b ON b.id = t.blob_id WHERE t.id IN (?, ?) AND `+comparisonEligible+`
		ORDER BY t.id FOR UPDATE`, taskID, request.TargetTaskID, user.ID, comparison.MaxInputBytes)
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	var hasSource bool
	var targetName, targetBlobID string
	for rows.Next() {
		var id, name, blobID string
		if err := rows.Scan(&id, &name, &blobID); err != nil {
			rows.Close()
			s.comparisonError(c, err)
			return
		}
		if id == taskID {
			hasSource = true
		} else {
			targetName, targetBlobID = name, blobID
		}
	}
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		s.comparisonError(c, rowErr)
		return
	}
	if !hasSource {
		c.JSON(http.StatusNotFound, gin.H{"error": "comparison_source_unavailable"})
		return
	}
	var batchConflict bool
	if err := tx.QueryRowContext(c, `SELECT EXISTS(SELECT 1 FROM binary_comparison_batches
		WHERE source_task_id = ? AND created_by = ? AND idempotency_key = ?)`, taskID, user.ID, key).Scan(&batchConflict); err != nil {
		s.comparisonError(c, err)
		return
	}
	if batchConflict {
		c.JSON(http.StatusConflict, gin.H{"error": "idempotency_key_conflict"})
		return
	}
	var id, priorTarget string
	err = tx.QueryRowContext(c, `SELECT r.id, b.target_task_id FROM runs r
		JOIN binary_comparisons b ON b.run_id = r.id
		WHERE r.created_by = ? AND r.kind = ? AND r.subject_id = ? AND r.idempotency_key = ?`,
		user.ID, job.KindBinaryCompare, taskID, key).Scan(&id, &priorTarget)
	switch {
	case err == nil:
		if priorTarget != request.TargetTaskID {
			c.JSON(http.StatusConflict, gin.H{"error": "idempotency_key_conflict"})
		} else {
			c.JSON(http.StatusOK, gin.H{"id": id})
		}
		return
	case !errors.Is(err, sql.ErrNoRows):
		s.comparisonError(c, err)
		return
	case targetBlobID == "":
		c.JSON(http.StatusNotFound, gin.H{"error": "comparison_target_unavailable"})
		return
	}

	id, err = insertComparisonRun(c, tx, taskID, user.ID, key, request.TargetTaskID, targetBlobID, targetName)
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	if err := tx.Commit(); err != nil {
		s.comparisonError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id})
}

func insertComparisonRun(c *gin.Context, tx *sql.Tx, taskID string, userID uint64, key, targetTaskID, targetBlobID, targetName string) (string, error) {
	id, err := identity.UUID()
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(c, `INSERT INTO runs
		(id, kind, task_id, subject_type, subject_id, created_by, idempotency_key)
		VALUES (?, ?, ?, 'task', ?, ?, ?)`, id, job.KindBinaryCompare, taskID, taskID, userID, key)
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(c, `INSERT INTO binary_comparisons (run_id, target_task_id, target_blob_id, target_name)
		VALUES (?, ?, ?, ?)`, id, targetTaskID, targetBlobID, targetName)
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(c, `INSERT INTO jobs (run_id, kind) VALUES (?, ?)`, id, job.KindBinaryCompare)
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(c, `INSERT INTO audit_logs
		(actor_user_id, action, object_type, object_id, request_id, client_ip, outcome, details)
		VALUES (?, 'run.create', 'run', ?, ?, ?, 'success', JSON_OBJECT('kind', ?, 'subjectId', ?, 'targetTaskId', ?))`,
		userID, id, c.GetString("requestID"), c.ClientIP(), job.KindBinaryCompare, taskID, targetTaskID)
	return id, err
}

func (s *taskService) comparisonError(c *gin.Context, err error) {
	slog.Error("binary comparison request failed", "request_id", c.GetString("requestID"), "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "comparison_request_failed"})
}
