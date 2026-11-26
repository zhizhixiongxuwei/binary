package app

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"binaryscan.local/backend/internal/deepscan"
	"binaryscan.local/backend/internal/job"

	"github.com/gin-gonic/gin"
)

func TestUploadCredentialIsScopedAndRevocable(t *testing.T) {
	s := cleanupTestService(t)
	auth := newAuthService(s.db)
	router := gin.New()
	owner := currentUser{ID: 1, Role: "operator"}
	router.POST("/credentials", func(c *gin.Context) { c.Set("currentUser", owner); auth.createUploadCredential(c) })
	router.GET("/credentials", func(c *gin.Context) { c.Set("currentUser", owner); auth.listUploadCredentials(c) })
	router.DELETE("/credentials/:credentialID", func(c *gin.Context) { c.Set("currentUser", owner); auth.revokeUploadCredential(c) })
	router.POST("/automation/uploads", auth.authenticateUploadCredential(), s.createUpload)
	router.GET("/me", auth.authenticate(), auth.me)

	send := func(method, route, token, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, route, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Idempotency-Key", "automation-test")
		router.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s status %d, want %d: %s", method, route, w.Code, status, w.Body)
		}
		return w
	}
	resp := send("POST", "/credentials", "", `{"name":"CI","expiryDays":3}`, 201)
	var created struct {
		Token      string           `json:"token"`
		Credential uploadCredential `json:"credential"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &created); err != nil || created.Credential.ID == "" || resp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create credential response invalid: %v", err)
	}
	listed := send("GET", "/credentials", "", "", 200)
	if strings.Contains(listed.Body.String(), created.Token) {
		t.Fatal("token was exposed by list route")
	}
	var uploadID string
	uploaded := send("POST", "/automation/uploads", created.Token, `{"filename":"test.bin","size":16,"allow_raw":true}`, 201)
	var upload uploadSessionResponse
	if err := json.Unmarshal(uploaded.Body.Bytes(), &upload); err != nil {
		t.Fatal(err)
	}
	uploadID = upload.ID
	cleanupCount(t, s, `SELECT COUNT(*) FROM uploads WHERE id = ? AND created_by = 1`, 1, uploadID)
	send("GET", "/me", created.Token, "", 401)
	owner.ID = 2
	send("DELETE", "/credentials/"+created.Credential.ID, "", "", 404)
	owner.ID = 1
	send("DELETE", "/credentials/"+created.Credential.ID, "", "", 204)
	send("POST", "/automation/uploads", created.Token, `{"filename":"test.bin","size":16,"allow_raw":true}`, 401)
}

func TestAlertPublicationIsVersionedAndUsesSameComponentEvidence(t *testing.T) {
	s := cleanupTestService(t)
	const taskID = "76000000-0000-4000-8000-000000000001"
	const runID = "76000000-0000-4000-8000-000000000002"
	cleanupBlob(t, s, "alert-blob")
	cleanupExec(t, s, `INSERT INTO tasks (id, created_by, blob_id, display_name, analysis_mode, status)
		VALUES (?, 1, 'alert-blob', 'Firm', 'binary', 'ready')`, taskID)
	router := gin.New()
	owner := currentUser{ID: 1, Role: "operator"}
	router.Use(func(c *gin.Context) { c.Set("currentUser", owner) })
	router.POST("/policies", s.saveAlertPolicy)
	router.PUT("/policies/:policyID", s.saveAlertPolicy)
	router.POST("/preview", s.previewAlertPolicy)
	router.GET("/alerts", s.listAlerts)
	send := func(method, route, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(method, route, strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("%s %s status %d, want %d: %s", method, route, w.Code, status, w.Body)
		}
		return w
	}

	const definition = `{"scope":"component","rule":{"op":"all","children":[
		{"op":"eq","field":"component.name","value":"demo"},
		{"op":"eq","field":"license.id","value":"MIT"},
		{"op":"atLeast","field":"vulnerability.severity","value":"high"}]}}`
	input := `{"name":"CI guard","enabled":true,"definition":` + definition + `}`
	created := send("POST", "/policies", input, 201)
	var policy struct{ ID string }
	if err := json.Unmarshal(created.Body.Bytes(), &policy); err != nil || policy.ID == "" {
		t.Fatalf("no policy ID: %v", err)
	}
	previewReq := `{"taskId":"` + taskID + `","definition":` + definition + `}`
	if response := send("POST", "/preview", previewReq, 200); !strings.Contains(response.Body.String(), "insufficient_data") {
		t.Fatalf("expected incomplete preview: %s", response.Body)
	}

	repo := job.NewRepository(s.db)
	if err := repo.EnsurePool(t.Context(), "deep-scan", 1); err != nil {
		t.Fatal(err)
	}
	cleanupExec(t, s, `INSERT INTO runs (id, kind, task_id, subject_type, subject_id, idempotency_key)
		VALUES (?, 'deep_scan', ?, 'file_node', ?, 'alert-test')`, runID, taskID, taskID)
	cleanupExec(t, s, `INSERT INTO jobs (run_id, kind) VALUES (?, 'deep_scan')`, runID)
	claim, err := repo.Claim(t.Context(), "test-worker", []job.Kind{job.KindDeepScan}, time.Minute)
	if err != nil || claim == nil {
		t.Fatalf("cannot claim scanner job: %v", err)
	}
	if _, err := repo.Start(t.Context(), "test-worker", *claim); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(deepscan.Result{ComponentsComplete: true, Components: []deepscan.Component{{
		Path: "firmware!/lib/demo.jar", Name: "demo", Licenses: []string{"MIT"}, LicensesComplete: true,
		Vulnerabilities: []deepscan.Vulnerability{{ID: "TEST-ONLY", Severity: "HIGH"}}, VulnerabilitiesComplete: true,
	}}})
	cleanupExec(t, s, `INSERT INTO deep_scan_results (run_id, result) VALUES (?, ?)`, runID, body)
	if err := repo.WithFence(t.Context(), *claim, func(_ *sql.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	disable := `{"version":1,"name":"Disabled","enabled":false,"definition":` + definition + `}`
	send("PUT", "/policies/"+policy.ID, disable, 200)
	send("PUT", "/policies/"+policy.ID, disable, 409)
	for index := range 2 {
		worked, err := s.evaluateNextAlertEvent(t.Context())
		if err != nil || worked != (index == 0) {
			t.Fatalf("evaluate event index=%d worked=%v error=%v", index, worked, err)
		}
	}
	cleanupCount(t, s, `SELECT COUNT(*) FROM alert_evaluations WHERE policy_version=1 AND state='matched'`, 1)
	alerts := send("GET", "/alerts", "", 200)
	if !strings.Contains(alerts.Body.String(), "firmware!/lib/demo.jar") || !strings.Contains(alerts.Body.String(), "CI guard") {
		t.Fatalf("missing published evidence/version: %s", alerts.Body)
	}
	owner.ID = 2
	send("POST", "/preview", previewReq, 404)
	if other := send("GET", "/alerts", "", 200); strings.Contains(other.Body.String(), "CI guard") {
		t.Fatal("another owner received an alert")
	}
}
