package app

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"binaryscan.local/backend/internal/comparison"
	"binaryscan.local/backend/internal/identity"
	"binaryscan.local/backend/internal/job"

	"github.com/gin-gonic/gin"
)

const maxComparisonTargets = 20

type comparisonBatch struct {
	BatchID string               `json:"batchId"`
	Items   []comparisonBatchRun `json:"items"`
}

type comparisonBatchRun struct {
	ID           string `json:"id"`
	TargetTaskID string `json:"targetTaskId"`
}

func (s *taskService) queueComparisonBatch(c *gin.Context, taskID string, userID uint64, key string, targets []string) {
	if len(targets) == 0 || len(targets) > maxComparisonTargets {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_comparison_request"})
		return
	}
	seen := map[string]bool{taskID: true}
	args := []any{taskID}
	for _, target := range targets {
		if !canonicalUUID(target) || seen[target] {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_comparison_request"})
			return
		}
		seen[target] = true
		args = append(args, target)
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	args = append(args, userID, comparison.MaxInputBytes)
	intent := sha256.Sum256([]byte(strings.Join(targets, ",")))

	tx, err := s.db.BeginTx(c, nil)
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	defer tx.Rollback()
	// Lock all eligible inputs before creating jobs or retaining target blobs.
	rows, err := tx.QueryContext(c, `SELECT t.id, t.display_name, b.id FROM tasks t
		JOIN blobs b ON b.id = t.blob_id WHERE t.id IN (`+placeholders+`) AND `+comparisonEligible+`
		ORDER BY t.id FOR UPDATE`, args...)
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	type input struct{ name, blobID string }
	inputs := make(map[string]input, len(seen))
	for rows.Next() {
		var id string
		var item input
		if err := rows.Scan(&id, &item.name, &item.blobID); err != nil {
			rows.Close()
			s.comparisonError(c, err)
			return
		}
		inputs[id] = item
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.comparisonError(c, err)
		return
	}
	if _, found := inputs[taskID]; !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "comparison_source_unavailable"})
		return
	}
	response := comparisonBatch{Items: make([]comparisonBatchRun, 0, len(targets))}
	var priorIntent []byte
	err = tx.QueryRowContext(c, `SELECT id, request_sha256 FROM binary_comparison_batches
		WHERE source_task_id = ? AND created_by = ? AND idempotency_key = ?`, taskID, userID, key).Scan(&response.BatchID, &priorIntent)
	if err == nil {
		if !bytes.Equal(intent[:], priorIntent) {
			c.JSON(http.StatusConflict, gin.H{"error": "idempotency_key_conflict"})
			return
		}
		items, err := loadComparisonBatchRuns(c, tx, response.BatchID)
		if err != nil {
			s.comparisonError(c, err)
			return
		}
		response.Items = items
		c.JSON(http.StatusOK, response)
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		s.comparisonError(c, err)
		return
	}
	var singleConflict bool
	if err := tx.QueryRowContext(c, `SELECT EXISTS(SELECT 1 FROM runs
		WHERE created_by = ? AND kind = ? AND subject_id = ? AND idempotency_key = ?)`,
		userID, job.KindBinaryCompare, taskID, key).Scan(&singleConflict); err != nil {
		s.comparisonError(c, err)
		return
	}
	if singleConflict {
		c.JSON(http.StatusConflict, gin.H{"error": "idempotency_key_conflict"})
		return
	}
	if len(inputs) != len(seen) {
		c.JSON(http.StatusNotFound, gin.H{"error": "comparison_target_unavailable"})
		return
	}

	response.BatchID, err = identity.UUID()
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	if _, err := tx.ExecContext(c, `INSERT INTO binary_comparison_batches
		(id, source_task_id, created_by, idempotency_key, request_sha256) VALUES (?, ?, ?, ?, ?)`,
		response.BatchID, taskID, userID, key, intent[:]); err != nil {
		s.comparisonError(c, err)
		return
	}
	for position, target := range targets {
		input := inputs[target]
		id, err := insertComparisonRun(c, tx, taskID, userID, "batch-"+response.BatchID+"-"+target, target, input.blobID, input.name)
		if err != nil {
			s.comparisonError(c, err)
			return
		}
		if _, err := tx.ExecContext(c, `INSERT INTO binary_comparison_batch_runs (batch_id, run_id, position) VALUES (?, ?, ?)`,
			response.BatchID, id, position); err != nil {
			s.comparisonError(c, err)
			return
		}
		response.Items = append(response.Items, comparisonBatchRun{ID: id, TargetTaskID: target})
	}
	if err := tx.Commit(); err != nil {
		s.comparisonError(c, err)
		return
	}
	c.JSON(http.StatusCreated, response)
}

func loadComparisonBatchRuns(c *gin.Context, tx *sql.Tx, id string) ([]comparisonBatchRun, error) {
	rows, err := tx.QueryContext(c, `SELECT m.run_id, c.target_task_id FROM binary_comparison_batch_runs m
		JOIN binary_comparisons c ON c.run_id = m.run_id WHERE m.batch_id = ? ORDER BY m.position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]comparisonBatchRun, 0)
	for rows.Next() {
		var item comparisonBatchRun
		if err := rows.Scan(&item.ID, &item.TargetTaskID); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
