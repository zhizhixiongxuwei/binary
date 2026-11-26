package app

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"binaryscan.local/backend/internal/comparison"
	"binaryscan.local/backend/internal/identity"
	"binaryscan.local/backend/internal/storage"
	"github.com/gin-gonic/gin"
)

const codeComparisonManifestLimit = 8 << 20

var errCodeProjectUnavailable = errors.New("verified Ghidra project profile is unavailable")

type codeComparisonRequestInput struct {
	Format       string `json:"format"`
	Tool         string `json:"tool"`
	Architecture string `json:"architecture"`
	Content      string `json:"content"`
	ProjectID    string `json:"projectId"`
	Entry        string `json:"entry"`
}

type codeComparisonRecord struct {
	ID        string          `json:"id"`
	CreatedAt time.Time       `json:"createdAt"`
	Result    json.RawMessage `json:"result"`
}

type codeComparisonProject struct {
	ID           string                   `json:"id"`
	TaskID       string                   `json:"taskId"`
	DisplayName  string                   `json:"displayName"`
	Architecture string                   `json:"architecture,omitempty"`
	Functions    []codeComparisonFunction `json:"functions,omitempty"`
	storageKey   string
	manifestHash []byte
}

type codeComparisonFunction struct {
	Name    string `json:"name"`
	Entry   string `json:"entry"`
	Partial bool   `json:"partial"`
}

const codeProjectSQL = `SELECT p.id, p.task_id, CONCAT(t.display_name, ' · ', f.logical_path),
	p.root_storage_key, p.manifest_sha256
	FROM source_projects p
	JOIN tasks t ON t.id = p.task_id AND t.deleted_at IS NULL
	JOIN file_nodes f ON f.id = p.file_node_id
	WHERE t.created_by = ? AND p.source_kind = 'native' AND p.state = 'ready'
	AND p.deleted_at IS NULL AND p.manifest_sha256 IS NOT NULL`

func (s *taskService) validateCodeComparisonTask(c *gin.Context, taskID string, owner uint64) bool {
	if !canonicalUUID(taskID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_comparison_request"})
		return false
	}
	var exists bool
	err := s.db.QueryRowContext(c, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id = ? AND created_by = ?
		AND analysis_mode = 'binary' AND status = 'ready' AND deleted_at IS NULL)`, taskID, owner).Scan(&exists)
	if err != nil {
		s.comparisonError(c, err)
	} else if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "comparison_source_unavailable"})
	}
	return err == nil && exists
}

func (s *taskService) listCodeComparisonProjects(c *gin.Context) {
	taskID, owner := c.Param("taskID"), mustCurrentUser(c).ID
	q, projectID := strings.TrimSpace(c.Query("q")), c.Query("projectId")
	if !s.validateCodeComparisonTask(c, taskID, owner) {
		return
	}
	if len(q) > 512 || (projectID != "" && !canonicalUUID(projectID)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_comparison_request"})
		return
	}
	if projectID != "" {
		item, native, err := s.loadCodeProfile(c, owner, projectID)
		if err != nil {
			s.codeComparisonInputError(c, err, "")
			return
		}
		item.Architecture = native.LanguageID
		item.Functions = make([]codeComparisonFunction, 0)
		q = strings.ToLower(q)
		for _, f := range native.Functions {
			if !strings.Contains(strings.ToLower(f.Name), q) && !strings.Contains(strings.ToLower(f.Entry), q) {
				continue
			}
			item.Functions = append(item.Functions, codeComparisonFunction{Name: f.Name, Entry: f.Entry, Partial: f.Partial})
			if len(item.Functions) == 100 {
				break
			}
		}
		c.JSON(http.StatusOK, gin.H{"items": []codeComparisonProject{item}})
		return
	}

	rows, err := s.db.QueryContext(c, codeProjectSQL+`
		AND LOCATE(?, CONCAT(t.display_name, ' · ', f.logical_path)) > 0
		ORDER BY p.created_at DESC, p.id DESC LIMIT 50`, owner, q)
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	defer rows.Close()
	items := make([]codeComparisonProject, 0)
	for rows.Next() {
		var item codeComparisonProject
		if err := rows.Scan(&item.ID, &item.TaskID, &item.DisplayName, &item.storageKey, &item.manifestHash); err != nil {
			s.comparisonError(c, err)
			return
		}
		_, manifest, err := s.openCodeProject(item)
		if err == nil && manifest.NativeProfile != nil {
			items = append(items, item)
		}
		if len(items) == 30 {
			break
		}
	}
	if err := rows.Err(); err != nil {
		s.comparisonError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *taskService) loadCodeProfile(c *gin.Context, owner uint64, projectID string) (codeComparisonProject, *storage.NativeProfile, error) {
	var item codeComparisonProject
	err := s.db.QueryRowContext(c, codeProjectSQL+" AND p.id = ?", owner, projectID).
		Scan(&item.ID, &item.TaskID, &item.DisplayName, &item.storageKey, &item.manifestHash)
	if err != nil {
		return codeComparisonProject{}, nil, err
	}
	root, manifest, err := s.openCodeProject(item)
	if err != nil {
		return item, nil, err
	}
	native, err := storage.ReadNativeProfile(root, manifest)
	if err != nil || native == nil {
		return item, nil, errCodeProjectUnavailable
	}
	return item, native, nil
}

func (s *taskService) openCodeProject(item codeComparisonProject) (string, storage.Manifest, error) {
	var manifest storage.Manifest
	root, err := exportStoragePath(filepath.Join(s.storageRoot, "projects", "native"), item.storageKey)
	if err != nil {
		return "", manifest, errCodeProjectUnavailable
	}
	path, err := exportStoragePath(root, "project.json")
	if err != nil {
		return "", manifest, errCodeProjectUnavailable
	}
	stream, err := os.Open(path)
	if err != nil {
		return "", manifest, errCodeProjectUnavailable
	}
	defer stream.Close()
	info, err := stream.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > codeComparisonManifestLimit {
		return "", manifest, errCodeProjectUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(stream, codeComparisonManifestLimit+1))
	digest := sha256.Sum256(body)
	if err != nil || len(body) > codeComparisonManifestLimit || !bytes.Equal(digest[:], item.manifestHash) ||
		json.Unmarshal(body, &manifest) != nil || manifest.ProjectID != item.ID ||
		manifest.Kind != "native" || manifest.ToolName != "ghidra" {
		return "", storage.Manifest{}, errCodeProjectUnavailable
	}
	return root, manifest, nil
}

func (s *taskService) codeComparisonInput(c *gin.Context, owner uint64, input codeComparisonRequestInput) (comparison.CodeProfile, error) {
	if input.Format == "project" {
		if !canonicalUUID(input.ProjectID) || input.Tool != "" || input.Content != "" || input.Architecture != "" || len(input.Entry) > 128 {
			return comparison.CodeProfile{}, comparison.ErrCodeInput
		}
		_, profile, err := s.loadCodeProfile(c, owner, input.ProjectID)
		if err != nil {
			return comparison.CodeProfile{}, err
		}
		return comparison.FromNativeProfile(profile, "ghidra", input.Entry)
	}
	if input.ProjectID != "" || input.Entry != "" {
		return comparison.CodeProfile{}, comparison.ErrCodeInput
	}
	return comparison.ParseCodeImport(input.Tool, input.Format, input.Architecture, input.Content)
}

func (s *taskService) compareCode(c *gin.Context) {
	taskID, owner := c.Param("taskID"), mustCurrentUser(c).ID
	if !s.validateCodeComparisonTask(c, taskID, owner) {
		return
	}
	var request struct {
		Source codeComparisonRequestInput `json:"source"`
		Target codeComparisonRequestInput `json:"target"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 12<<20)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_comparison_request"})
		return
	}
	source, err := s.codeComparisonInput(c, owner, request.Source)
	if err != nil {
		s.codeComparisonInputError(c, err, "source")
		return
	}
	target, err := s.codeComparisonInput(c, owner, request.Target)
	if err != nil {
		s.codeComparisonInputError(c, err, "target")
		return
	}
	result, err := comparison.CompareCode(c.Request.Context(), source, target)
	if err != nil {
		s.codeComparisonInputError(c, err, "")
		return
	}
	record, err := s.persistCodeComparison(c, taskID, owner, result)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "comparison_source_unavailable"})
		return
	}
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	c.JSON(http.StatusCreated, record)
}

func (s *taskService) persistCodeComparison(c *gin.Context, taskID string, owner uint64, result comparison.CodeResult) (codeComparisonRecord, error) {
	body, err := json.Marshal(result)
	if err != nil {
		return codeComparisonRecord{}, err
	}
	id, err := identity.UUID()
	if err != nil {
		return codeComparisonRecord{}, err
	}
	tx, err := s.db.BeginTx(c, nil)
	if err != nil {
		return codeComparisonRecord{}, err
	}
	defer tx.Rollback()
	var item codeComparisonRecord
	item.ID, item.Result = id, body
	var locked string
	if err := tx.QueryRowContext(c, `SELECT id FROM tasks WHERE id = ? AND created_by = ?
		AND analysis_mode = 'binary' AND status = 'ready' AND deleted_at IS NULL FOR UPDATE`, taskID, owner).Scan(&locked); err != nil {
		return codeComparisonRecord{}, err
	}
	if _, err := tx.ExecContext(c, `INSERT INTO code_comparisons (id, task_id, created_by, result) VALUES (?, ?, ?, ?)`,
		id, taskID, owner, body); err != nil {
		return codeComparisonRecord{}, err
	}
	if err := tx.QueryRowContext(c, "SELECT created_at FROM code_comparisons WHERE id = ?", id).Scan(&item.CreatedAt); err != nil {
		return codeComparisonRecord{}, err
	}
	if _, err := tx.ExecContext(c, `INSERT INTO audit_logs
		(actor_user_id, action, object_type, object_id, request_id, client_ip, outcome, details)
		VALUES (?, 'comparison.code.create', 'task', ?, ?, ?, 'success',
		JSON_OBJECT('comparisonId', ?, 'sourceTool', ?, 'targetTool', ?))`, owner, taskID,
		c.GetString("requestID"), c.ClientIP(), id, result.Source.Tool, result.Target.Tool); err != nil {
		return codeComparisonRecord{}, err
	}
	return item, tx.Commit()
}

func (s *taskService) listCodeComparisons(c *gin.Context) {
	taskID, owner := c.Param("taskID"), mustCurrentUser(c).ID
	if !s.validateCodeComparisonTask(c, taskID, owner) {
		return
	}
	rows, err := s.db.QueryContext(c, `SELECT id, result, created_at FROM code_comparisons
		WHERE task_id = ? AND created_by = ? ORDER BY created_at DESC, id DESC LIMIT 30`, taskID, owner)
	if err != nil {
		s.comparisonError(c, err)
		return
	}
	defer rows.Close()
	items := make([]codeComparisonRecord, 0)
	for rows.Next() {
		var item codeComparisonRecord
		var result []byte
		if err := rows.Scan(&item.ID, &result, &item.CreatedAt); err != nil {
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

func (s *taskService) codeComparisonInputError(c *gin.Context, err error, side string) {
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, errCodeProjectUnavailable):
		c.JSON(http.StatusNotFound, gin.H{"error": "comparison_project_unavailable", "side": side})
	case errors.Is(err, comparison.ErrCodeInput), errors.Is(err, comparison.ErrCodeTooShort):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid_comparison_code_input", "side": side})
	case errors.Is(err, comparison.ErrCodeArchitecture):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "comparison_incompatible_architecture"})
	default:
		s.comparisonError(c, err)
	}
}
