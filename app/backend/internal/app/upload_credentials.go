package app

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"binaryscan.local/backend/internal/identity"
	"github.com/gin-gonic/gin"
)

const uploadTokenPrefix = "bs_upload_"

type uploadCredential struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
}

func (a *authService) listUploadCredentials(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	rows, err := a.db.QueryContext(c, `SELECT id, name, created_at, expires_at, revoked_at
		FROM upload_credentials WHERE owner_id = ? ORDER BY (revoked_at IS NULL AND expires_at > UTC_TIMESTAMP(6)) DESC,
		created_at DESC, id DESC LIMIT 100`, mustCurrentUser(c).ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credentials_unavailable"})
		return
	}
	defer rows.Close()
	items := make([]uploadCredential, 0)
	for rows.Next() {
		var item uploadCredential
		if err := rows.Scan(&item.ID, &item.Name, &item.CreatedAt, &item.ExpiresAt, &item.RevokedAt); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credentials_unavailable"})
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credentials_unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (a *authService) createUploadCredential(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	user := mustCurrentUser(c)
	if user.MustChangePassword {
		c.JSON(http.StatusForbidden, gin.H{"error": "password_change_required"})
		return
	}
	var request struct {
		Name       string `json:"name"`
		ExpiryDays int    `json:"expiryDays"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_upload_credential"})
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	if request.ExpiryDays == 0 {
		request.ExpiryDays = 30
	}
	if !validUploadText(request.Name, 120) || request.ExpiryDays < 1 || request.ExpiryDays > 90 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_upload_credential"})
		return
	}
	random, _, err := secureToken(32)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_create_failed"})
		return
	}
	id, err := identity.UUID()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_create_failed"})
		return
	}
	token := uploadTokenPrefix + random
	digest := sha256.Sum256([]byte(token))
	now := time.Now().UTC()
	item := uploadCredential{ID: id, Name: request.Name, CreatedAt: now, ExpiresAt: now.AddDate(0, 0, request.ExpiryDays)}

	tx, err := a.db.BeginTx(c, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_create_failed"})
		return
	}
	defer tx.Rollback()
	var ownerID uint64
	if err := tx.QueryRowContext(c, `SELECT id FROM users WHERE id = ? AND active = TRUE
		AND must_change_password = FALSE AND role IN ('administrator', 'operator') FOR UPDATE`, user.ID).Scan(&ownerID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_create_failed"})
		}
		return
	}
	var active int
	if err := tx.QueryRowContext(c, `SELECT COUNT(*) FROM upload_credentials
		WHERE owner_id = ? AND revoked_at IS NULL AND expires_at > UTC_TIMESTAMP(6)`, ownerID).Scan(&active); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_create_failed"})
		return
	}
	if active >= 20 {
		c.JSON(http.StatusConflict, gin.H{"error": "upload_credential_limit"})
		return
	}
	if _, err := tx.ExecContext(c, `INSERT INTO upload_credentials (id, owner_id, token_hash, name, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)`, id, ownerID, digest[:], item.Name, item.CreatedAt, item.ExpiresAt); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_create_failed"})
		return
	}
	if err := auditUploadCredential(c, tx, ownerID, "upload.credential.create", id); err != nil || tx.Commit() != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_create_failed"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"credential": item, "token": token})
}

func (a *authService) revokeUploadCredential(c *gin.Context) {
	user, id := mustCurrentUser(c), c.Param("credentialID")
	if !canonicalUUID(id) {
		c.JSON(http.StatusNotFound, gin.H{"error": "upload_credential_not_found"})
		return
	}
	tx, err := a.db.BeginTx(c, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_revoke_failed"})
		return
	}
	defer tx.Rollback()
	var revoked sql.NullTime
	err = tx.QueryRowContext(c, `SELECT revoked_at FROM upload_credentials WHERE id = ? AND owner_id = ? FOR UPDATE`, id, user.ID).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "upload_credential_not_found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_revoke_failed"})
		return
	}
	if !revoked.Valid {
		if _, err := tx.ExecContext(c, `UPDATE upload_credentials SET revoked_at = UTC_TIMESTAMP(6) WHERE id = ?`, id); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_revoke_failed"})
			return
		}
		if err := auditUploadCredential(c, tx, user.ID, "upload.credential.revoke", id); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_revoke_failed"})
			return
		}
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "upload_credential_revoke_failed"})
		return
	}
	c.Status(http.StatusNoContent)
}

func auditUploadCredential(c *gin.Context, tx *sql.Tx, userID uint64, action, id string) error {
	_, err := tx.ExecContext(c, `INSERT INTO audit_logs (actor_user_id, action, object_type, object_id,
		request_id, client_ip, outcome) VALUES (?, ?, 'upload_credential', ?, ?, ?, 'success')`,
		userID, action, id, c.GetString("requestID"), c.ClientIP())
	return err
}

// Browser session middleware never accepts upload tokens. The automation
// group has only the explicitly registered upload and run status routes.
func (a *authService) authenticateUploadCredential() gin.HandlerFunc {
	return func(c *gin.Context) {
		scheme, token, ok := strings.Cut(c.GetHeader("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || len(token) != len(uploadTokenPrefix)+43 ||
			!strings.HasPrefix(token, uploadTokenPrefix) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "upload_credential_required"})
			return
		}
		digest := sha256.Sum256([]byte(token))
		var user currentUser
		err := a.db.QueryRowContext(c, `SELECT u.id, u.public_id, u.username, u.role
			FROM upload_credentials k JOIN users u ON u.id = k.owner_id
			WHERE k.token_hash = ? AND k.revoked_at IS NULL AND k.expires_at > UTC_TIMESTAMP(6)
			AND u.active = TRUE AND u.must_change_password = FALSE AND u.role IN ('administrator', 'operator')`,
			digest[:]).Scan(&user.ID, &user.PublicID, &user.Username, &user.Role)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_upload_credential"})
			} else {
				c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "upload_credentials_unavailable"})
			}
			return
		}
		c.Set("currentUser", user)
		c.Next()
	}
}

func (s *taskService) automationTaskStatus(c *gin.Context) {
	var status, format string
	err := s.db.QueryRowContext(c, `SELECT status, COALESCE(detected_format, '') FROM tasks
		WHERE id = ? AND created_by = ? AND deleted_at IS NULL`, c.Param("taskID"), mustCurrentUser(c).ID).Scan(&status, &format)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "task_not_found"})
	} else if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "task_query_failed"})
	} else {
		c.JSON(http.StatusOK, gin.H{"taskId": c.Param("taskID"), "status": status, "detectedFormat": format})
	}
}
