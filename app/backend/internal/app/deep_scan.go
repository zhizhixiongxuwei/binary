package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"binaryscan.local/backend/internal/deepscan"
	"binaryscan.local/backend/internal/job"
	"github.com/gin-gonic/gin"
)

func (s *taskService) deepScanTarget(c *gin.Context) bool {
	var format string
	err := s.db.QueryRowContext(c, `SELECT COALESCE(f.detected_format, '')
		FROM file_nodes f
		JOIN tasks t ON t.id = f.task_id AND t.deleted_at IS NULL AND t.created_by = ?
		JOIN blobs b ON b.id = f.blob_id AND b.state = 'ready' AND b.deleted_at IS NULL
		WHERE f.id = ? AND f.task_id = ? AND f.node_kind = 'file'`,
		mustCurrentUser(c).ID, c.Param("fileID"), c.Param("taskID")).Scan(&format)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "file_not_found"})
		return false
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "file_query_failed"})
		return false
	}
	if !deepscan.Supports(format) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "deep_scan_not_supported"})
		return false
	}
	return true
}

func (s *taskService) queueDeepScan(c *gin.Context) {
	if s.deepScanTarget(c) {
		s.queueManualRun(c, c.Param("taskID"), "file_node", c.Param("fileID"), job.KindDeepScan)
	}
}

func (s *taskService) getDeepScan(c *gin.Context) {
	if !s.deepScanTarget(c) {
		return
	}
	var id, status, errorCode string
	var body []byte
	err := s.db.QueryRowContext(c, `SELECT r.id, r.status, COALESCE(r.error_code, ''), d.result
		FROM runs r LEFT JOIN deep_scan_results d ON d.run_id = r.id
		WHERE r.task_id = ? AND r.subject_id = ? AND r.kind = 'deep_scan'
		ORDER BY r.created_at DESC, r.id DESC LIMIT 1`, c.Param("taskID"), c.Param("fileID")).Scan(&id, &status, &errorCode, &body)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusOK, gin.H{"run": nil})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "deep_scan_query_failed"})
		return
	}
	result := gin.H{"id": id, "status": status}
	if errorCode != "" {
		result["errorCode"] = errorCode
	}
	if json.Valid(body) && (status == "complete" || status == "partial") {
		result["result"] = json.RawMessage(body)
	}
	c.JSON(http.StatusOK, gin.H{"run": result})
}
