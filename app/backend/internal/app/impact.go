package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"binaryscan.local/backend/internal/disposition"
	"binaryscan.local/backend/internal/impact"
	"github.com/gin-gonic/gin"
)

func registerImpactRoutes(r *gin.RouterGroup, s *taskService, auth *authService) {
	r.POST("/tasks/:taskID/impact-analyses", auth.requireCSRF(), requireOperator(), s.queueImpact)
	r.GET("/tasks/:taskID/impact-analyses/:runID", s.getImpact)
	r.POST("/tasks/:taskID/vulnerability-occurrences/:occurrenceID/disposition", auth.requireCSRF(), requireOperator(), s.changeDisposition)
	r.GET("/tasks/:taskID/vulnerability-occurrences/:occurrenceID/history", s.dispositionHistory)
}
func (s *taskService) queueImpact(c *gin.Context) {
	if !s.scaLive(c) {
		return
	}
	var r impact.RunRequest
	if !decodeSCA(c, &r) {
		return
	}
	if r.KnowledgeDigest != "" || r.Revisions != nil {
		c.JSON(400, gin.H{"error": "server_managed_analysis_fields"})
		return
	}
	result, e := (impact.Store{DB: s.db}).Queue(c, mustCurrentUser(c).ID, c.Param("taskID"), c.GetHeader("Idempotency-Key"), r)
	if e != nil {
		switch e.Error() {
		case "comparison_policy_not_allowed", "comparison_requires_java_sca":
			c.JSON(http.StatusBadRequest, gin.H{"error": e.Error()})
			return
		}
		s.scaError(c, e)
		return
	}
	c.JSON(202, gin.H{"run": result})
}
func (s *taskService) getImpact(c *gin.Context) {
	if !s.scaLive(c) {
		return
	}
	var status string
	var request []byte
	var elapsedMicros sql.NullInt64
	e := s.db.QueryRowContext(c, `SELECT status,request,TIMESTAMPDIFF(MICROSECOND, started_at, completed_at)
		FROM runs WHERE id=? AND task_id=? AND kind='impact_analysis'`, c.Param("runID"), c.Param("taskID")).Scan(&status, &request, &elapsedMicros)
	if e != nil {
		s.scaError(c, e)
		return
	}
	var options impact.RunRequest
	if e = json.Unmarshal(request, &options); e != nil {
		s.scaError(c, e)
		return
	}
	if options.Comparison {
		s.getImpactComparison(c, status, request)
		return
	}
	if c.Query("view") == "summary" {
		s.impactRunSummary(c, status, elapsedMicros)
		return
	}
	rows, e := s.db.QueryContext(c, `SELECT a.details FROM vulnerability_assessments a WHERE a.run_id=? ORDER BY a.occurrence_id LIMIT 100001`, c.Param("runID"))
	if e != nil {
		s.scaError(c, e)
		return
	}
	defer rows.Close()
	items := []json.RawMessage{}
	for rows.Next() {
		var b []byte
		if e = rows.Scan(&b); e != nil {
			s.scaError(c, e)
			return
		}
		items = append(items, json.RawMessage(b))
	}
	if e = rows.Err(); e != nil {
		s.scaError(c, e)
		return
	}
	c.JSON(200, gin.H{"status": status, "request": json.RawMessage(request), "items": items})
}

func (s *taskService) getImpactComparison(c *gin.Context, status string, request json.RawMessage) {
	runID := c.Param("runID")
	var summary json.RawMessage
	var raw []byte
	e := s.db.QueryRowContext(c, `SELECT summary FROM impact_comparisons WHERE run_id=?`, runID).Scan(&raw)
	if e == nil {
		summary = raw
	} else if !errors.Is(e, sql.ErrNoRows) || status == "complete" || status == "partial" {
		s.scaError(c, e)
		return
	}
	items := []json.RawMessage{}
	next := ""
	if summary != nil {
		const pageSize = 30
		rows, err := s.db.QueryContext(c, `SELECT occurrence_id, details FROM impact_comparison_occurrences
			WHERE run_id=? AND occurrence_id>? ORDER BY occurrence_id LIMIT ?`, runID, c.Query("cursor"), pageSize+1)
		if err != nil {
			s.scaError(c, err)
			return
		}
		defer rows.Close()
		var last string
		for rows.Next() {
			var id string
			var body []byte
			if err = rows.Scan(&id, &body); err != nil {
				s.scaError(c, err)
				return
			}
			if len(items) == pageSize {
				next = last
				break
			}
			items = append(items, body)
			last = id
		}
		if err = rows.Err(); err != nil {
			s.scaError(c, err)
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{"status": status, "request": request, "summary": summary, "items": items, "nextCursor": next})
}

func (s *taskService) impactRunSummary(c *gin.Context, status string, elapsedMicros sql.NullInt64) {
	counts := map[string]int64{"reachable": 0, "not_reachable": 0, "unknown": 0, "not_analyzed": 0}
	if status == "complete" || status == "partial" {
		rows, err := s.db.QueryContext(c, `SELECT reachability, COUNT(*) FROM vulnerability_assessments
			WHERE run_id=? GROUP BY reachability`, c.Param("runID"))
		if err != nil {
			s.scaError(c, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var state string
			var count int64
			if err = rows.Scan(&state, &count); err != nil {
				s.scaError(c, err)
				return
			}
			counts[state] = count
		}
		if err = rows.Err(); err != nil {
			s.scaError(c, err)
			return
		}
	}
	response := gin.H{"counts": counts, "status": status}
	if elapsedMicros.Valid && elapsedMicros.Int64 >= 0 {
		response["durationMs"] = elapsedMicros.Int64 / 1000
	}
	c.JSON(http.StatusOK, response)
}
func (s *taskService) changeDisposition(c *gin.Context) {
	if !s.scaLive(c) {
		return
	}
	var request disposition.Change
	if !decodeSCA(c, &request) {
		return
	}
	result, e := (disposition.Store{DB: s.db}).Change(c, c.Param("taskID"), c.Param("occurrenceID"), c.GetHeader("Idempotency-Key"), mustCurrentUser(c).ID, request)
	if e != nil {
		switch e.Error() {
		case "invalid_disposition_request", "restore_override_expiry_required", "disposition_expiry_invalid":
			c.JSON(http.StatusBadRequest, gin.H{"error": e.Error()})
		default:
			s.scaError(c, e)
		}
		return
	}
	c.JSON(200, gin.H{"item": result})
}
func (s *taskService) dispositionHistory(c *gin.Context) {
	if !s.scaLive(c) {
		return
	}
	rows, e := s.db.QueryContext(c, `SELECT e.details,e.created_at FROM disposition_events e JOIN vulnerability_occurrences o ON o.id=e.occurrence_id WHERE o.task_id=? AND o.id=? ORDER BY e.created_at DESC,e.id DESC LIMIT 200`, c.Param("taskID"), c.Param("occurrenceID"))
	if e != nil {
		s.scaError(c, e)
		return
	}
	defer rows.Close()
	items := []gin.H{}
	for rows.Next() {
		var b []byte
		var at string
		if e = rows.Scan(&b, &at); e != nil {
			s.scaError(c, e)
			return
		}
		items = append(items, gin.H{"event": json.RawMessage(b), "createdAt": at})
	}
	if e = rows.Err(); e != nil {
		s.scaError(c, e)
		return
	}
	c.JSON(200, gin.H{"items": items})
}
