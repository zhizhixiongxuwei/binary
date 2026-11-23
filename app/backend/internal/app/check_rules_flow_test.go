package app

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"binaryscan.local/backend/internal/checkrules"
	"binaryscan.local/backend/internal/config"
	"binaryscan.local/backend/internal/job"
	"binaryscan.local/backend/internal/scanner"
	"binaryscan.local/backend/internal/storage"
	"github.com/gin-gonic/gin"
)

// This uses a disposable database and temporary immutable source artifact. It
// exercises the actual API snapshot, job fence, Scanner HTTP boundary and report
// data without touching any bundled sample or deployed service.
func TestRuleSelectionFlowsFromQueueThroughWorkerAndReport(t *testing.T) {
	s, catalog := ruleCatalogFixture(t)
	ctx := context.Background()
	var sourcePosts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/rules" {
			_ = json.NewEncoder(w).Encode(catalog)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/check" {
			http.Error(w, "unexpected", 404)
			return
		}
		sourcePosts.Add(1)
		var request struct {
			ProjectID      string   `json:"projectId"`
			RuleIDs        []string `json:"ruleIds"`
			CatalogVersion string   `json:"catalogVersion"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("invalid checker request")
		}
		if len(request.RuleIDs) != 1 || request.RuleIDs[0] != "rule-a" || request.CatalogVersion != catalog.CatalogVersion {
			t.Error("worker did not transmit frozen selection")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"version": "checker-v1", "projectId": request.ProjectID, "status": "complete", "catalogVersion": catalog.CatalogVersion, "appliedRuleIds": request.RuleIDs, "diagnostics": []string{}, "findings": []map[string]any{{"ruleId": "rule-a", "severity": "high", "cwe": "CWE-120", "path": "unit.c", "line": 2, "column": 2, "title": "test finding", "message": "selected rule executed"}}})
	}))
	defer server.Close()
	cfg := config.Config{Worker: config.Worker{WorkRoot: t.TempDir(), BlobRoot: filepath.Join(s.storageRoot, "blobs"), ProjectRoot: filepath.Join(s.storageRoot, "projects"), ArtifactRoot: filepath.Join(s.storageRoot, "artifacts"), CCheckerURL: server.URL}}
	workspace, err := storage.NewWorkspace(cfg.Worker.WorkRoot, "decompile", 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Cleanup()
	if err := workspace.WriteFile("unit.c", "c", strings.NewReader("int value(void) {\n return 1;\n}\n")); err != nil {
		t.Fatal(err)
	}
	publication, err := workspace.PublishProject(filepath.Join(cfg.Worker.ProjectRoot, "native"), "project", storage.Manifest{RunID: "decompile", InputBlobID: "blob", InputSHA256: strings.Repeat("a", 64), Kind: "native", Language: "c", Quality: "source"})
	if err != nil {
		t.Fatal(err)
	}
	cleanupExec(t, s, `UPDATE source_projects SET manifest_sha256=? WHERE id='project'`, publication.ManifestSHA256[:])
	for _, file := range publication.Manifest.Files {
		digest, _ := hex.DecodeString(file.SHA256)
		cleanupExec(t, s, `INSERT INTO source_files (id,source_project_id,logical_path,language,sha256,size_bytes,line_count) VALUES (?,'project',?,'c',?,?,?)`, file.ID, file.Path, digest, file.SizeBytes, file.LineCount)
	}
	repository := job.NewRepository(s.db)
	if err := repository.EnsurePool(ctx, "c-check", 1); err != nil {
		t.Fatal(err)
	}
	executor, err := scanner.New(cfg, s.db, repository)
	if err != nil {
		t.Fatal(err)
	}
	launch := func(key string) *job.Claim {
		t.Helper()
		response := ruleRequest(s, key, ruleBody(catalog, "rule-a"))
		if response.Code != 201 {
			t.Fatal(response.Body.String())
		}
		claim, err := repository.Claim(ctx, "test-worker", []job.Kind{job.KindCCheck}, time.Minute)
		if err != nil || claim == nil {
			t.Fatalf("claim=%+v err=%v", claim, err)
		}
		if _, err := repository.Start(ctx, "test-worker", *claim); err != nil {
			t.Fatal(err)
		}
		return claim
	}
	first := launch("flow-one")
	if err := executor.Execute(ctx, *first); err != nil {
		t.Fatal(err)
	}
	if err := repository.Complete(ctx, "test-worker", *first, 1, job.Completion{RunStatus: "complete", JobStatus: "succeeded", AttemptStatus: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	cleanupCount(t, s, `SELECT COUNT(*) FROM findings WHERE rule_id='rule-a'`, 1)
	cleanupCount(t, s, `SELECT COUNT(*) FROM findings WHERE rule_id='rule-b'`, 0)
	var version string
	if err := s.db.QueryRow(`SELECT ruleset_version FROM runs WHERE id=?`, first.RunID).Scan(&version); err != nil || version != catalog.CatalogVersion {
		t.Fatalf("version=%s err=%v", version, err)
	}
	requestContext, _ := gin.CreateTestContext(httptest.NewRecorder())
	requestContext.Request = httptest.NewRequest("GET", "/", nil)
	snapshot, err := s.buildReportSnapshot(requestContext, "task", []string{first.RunID})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(buildHTMLReport(snapshot)), "启用 1/2 条规则") {
		t.Fatal("worker report lost selection scope")
	}
	second := launch("flow-two")
	catalog.CatalogVersion = "sha256:" + strings.Repeat("b", 64)
	if err := executor.Execute(ctx, *second); !errors.Is(err, checkrules.ErrVersion) {
		t.Fatalf("retry/catalog drift not rejected: %v", err)
	}
	if sourcePosts.Load() != 1 {
		t.Fatal("source was submitted after catalog drift")
	}
	cleanupCount(t, s, `SELECT COUNT(*) FROM findings WHERE run_id=?`, 0, second.RunID)
}

// Exercises the categorized queue, immutable archive input, worker publication
// and all report formats. The optional live Checker accepts actual Ghidra output.
func TestCategorizedSourceRunPersistsArchiveCoverage(t *testing.T) {
	s, catalog := ruleCatalogFixture(t)
	ctx := context.Background()
	catalog.Rules[0].Category = checkrules.CodeDefect
	catalog.Rules[1].Category = checkrules.CodeDefect
	catalog.Rules = append(catalog.Rules,
		checkrules.Rule{ID: "c-suspicious-remote-execution", Name: "行为", Language: "c", Category: checkrules.MaliciousCode},
		checkrules.Rule{ID: "c-hardcoded-password", Name: "凭据", Language: "c", Category: checkrules.SensitiveInformation},
		checkrules.Rule{ID: "c-config-debug-enabled", Name: "调试", Language: "c", Category: checkrules.ConfigurationSecurity},
	)
	ordinaryID := "rule-a"
	maliciousID := "c-suspicious-remote-execution"
	source := map[string]string{"unit.c": "int value(void) {\n return 1;\n}\n"}
	checkerURL := os.Getenv("BINARYSCAN_TEST_C_CHECKER_URL")
	if checkerURL != "" {
		var err error
		catalog, err = checkrules.Fetch(ctx, checkerURL, "c")
		if err != nil {
			t.Fatal(err)
		}
		ordinaryID = "cwe-242-gets"
		maliciousID = "c-hidden-authentication-bypass"
		dir := os.Getenv("BINARYSCAN_TEST_NATIVE_SOURCE")
		files, err := filepath.Glob(filepath.Join(dir, "*.c"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no generated C files in %s: %v", dir, err)
		}
		source = map[string]string{}
		for _, file := range files {
			body, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			source[filepath.Base(file)] = string(body)
		}
	} else {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/rules" {
				_ = json.NewEncoder(w).Encode(catalog)
				return
			}
			var request struct {
				ProjectID string   `json:"projectId"`
				RuleIDs   []string `json:"ruleIds"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			if strings.Join(request.RuleIDs, ",") != "c-hardcoded-password,c-suspicious-remote-execution,rule-a" {
				t.Errorf("source rules = %v", request.RuleIDs)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": "checker-v1", "projectId": request.ProjectID, "status": "complete",
				"catalogVersion": catalog.CatalogVersion, "appliedRuleIds": request.RuleIDs,
				"diagnostics": []string{}, "findings": []map[string]any{
					{"ruleId": maliciousID, "severity": "high", "path": "unit.c", "line": 2, "column": 2,
						"title": "test suspicious behavior", "message": "evidence is present"},
				},
			})
		}))
		defer server.Close()
		checkerURL = server.URL
	}
	storeRuleCatalog(t, s, "scanner:test", catalog)
	cleanupBlob(t, s, "archive")
	cleanupTask(t, s, "archive-task", "archive", "", "archive")
	cleanupExec(t, s, `INSERT INTO runs (id,kind,status,task_id,subject_type,subject_id,idempotency_key)
		VALUES ('import','archive_import','complete','archive-task','file_node','file-archive-task','import')`)
	cleanupExec(t, s, `INSERT INTO archive_entries (import_run_id, ordinal, logical_path, size_bytes, status, blob_id, created_task_id)
		VALUES ('import',1,'bin/agent.exe',4,'task_created','blob','task')`)
	const secret = "synthetic-archive-password"
	configText := "[server]\ndebug=true\n[auth]\npassword=" + secret + "\n"
	input, err := s.blobs.Ingest(strings.NewReader(configText), 1024)
	if err != nil {
		t.Fatal(err)
	}
	cleanupExec(t, s, `INSERT INTO blobs (id,sha256,size_bytes,storage_key) VALUES ('config-blob',?,?,?)`, input.SHA256[:], input.SizeBytes, input.StorageKey)
	cleanupExec(t, s, `INSERT INTO archive_entries (import_run_id,ordinal,logical_path,size_bytes,status,blob_id)
		VALUES ('import',2,'bin/agent.ini',?,'materialized','config-blob')`, input.SizeBytes)
	cleanupExec(t, s, `UPDATE source_projects SET input_blob_id='blob' WHERE id='project'`)
	cfg := config.Config{Worker: config.Worker{WorkRoot: t.TempDir(), BlobRoot: filepath.Join(s.storageRoot, "blobs"),
		ProjectRoot: filepath.Join(s.storageRoot, "projects"), ArtifactRoot: filepath.Join(s.storageRoot, "artifacts"), CCheckerURL: checkerURL}}
	workspace, err := storage.NewWorkspace(cfg.Worker.WorkRoot, "decompile", 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Cleanup()
	for name, text := range source {
		if err := workspace.WriteFile(name, "c", strings.NewReader(text)); err != nil {
			t.Fatal(err)
		}
	}
	publication, err := workspace.PublishProject(filepath.Join(cfg.Worker.ProjectRoot, "native"), "project",
		storage.Manifest{RunID: "decompile", InputBlobID: "blob", InputSHA256: strings.Repeat("a", 64), Kind: "native", Language: "c", Quality: "source"})
	if err != nil {
		t.Fatal(err)
	}
	cleanupExec(t, s, `UPDATE source_projects SET manifest_sha256=? WHERE id='project'`, publication.ManifestSHA256[:])
	for _, file := range publication.Manifest.Files {
		digest, _ := hex.DecodeString(file.SHA256)
		cleanupExec(t, s, `INSERT INTO source_files (id,source_project_id,logical_path,language,sha256,size_bytes,line_count)
			VALUES (?,'project',?,'c',?,?,?)`, file.ID, file.Path, digest, file.SizeBytes, file.LineCount)
	}
	repo := job.NewRepository(s.db)
	if err := repo.EnsurePool(ctx, "c-check", 1); err != nil {
		t.Fatal(err)
	}
	worker, err := scanner.New(cfg, s.db, repo)
	if err != nil {
		t.Fatal(err)
	}
	if response := ruleRequest(s, "categorization", ruleBody(catalog, ordinaryID)); response.Code != 201 {
		t.Fatal(response.Body.String())
	}
	if response := ruleRequest(s, "categorization", ruleBody(catalog, ordinaryID)); response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	claim, err := repo.Claim(ctx, "worker", []job.Kind{job.KindCCheck}, time.Minute)
	if err != nil || claim == nil {
		t.Fatalf("claim=%v err=%v", claim, err)
	}
	if _, err := repo.Start(ctx, "worker", *claim); err != nil {
		t.Fatal(err)
	}
	if err := worker.Execute(ctx, *claim); err != nil {
		t.Fatal(err)
	}
	if err := repo.Complete(ctx, "worker", *claim, 1, job.Completion{RunStatus: "complete", JobStatus: "succeeded", AttemptStatus: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{maliciousID, "c-hardcoded-password", "c-config-debug-enabled"} {
		cleanupCount(t, s, `SELECT COUNT(*) FROM findings WHERE run_id=? AND rule_id=?`, 1, claim.RunID, rule)
	}
	reportCtx, _ := gin.CreateTestContext(httptest.NewRecorder())
	reportCtx.Request = httptest.NewRequest("GET", "/", nil)
	snapshot, err := s.buildReportSnapshot(reportCtx, "task", []string{claim.RunID})
	if err != nil {
		t.Fatal(err)
	}
	sections := reportMapSlice(snapshot["sections"])
	if len(sections) != 4 || sections[1]["findingCount"] != 1 || sections[2]["findingCount"] != 1 || sections[3]["findingCount"] != 1 {
		t.Fatalf("sections = %+v", sections)
	}
	body, err := json.Marshal(snapshot)
	if err != nil || strings.Contains(string(body), secret) || !strings.Contains(string(body), "bin/agent.ini") {
		t.Fatalf("configuration finding escaped its sanitized snapshot: %v", err)
	}
	html := string(buildHTMLReport(snapshot))
	if !strings.Contains(html, "配置安全报告（1）") || !strings.Contains(html, "已检查适用配置项") || strings.Contains(html, secret) {
		t.Fatal("HTML section did not render the sanitized configuration result")
	}
	router := gin.New()
	router.POST("/tasks/:taskID/reports", func(c *gin.Context) {
		c.Set("currentUser", currentUser{ID: 1, Role: "operator"})
		s.createReport(c)
	})
	router.GET("/reports/:reportID", s.downloadReport)
	for _, format := range []string{"html", "docx", "json"} {
		payload, err := json.Marshal(reportRequest{Format: format, RunIDs: []string{claim.RunID}})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/tasks/task/reports", bytes.NewReader(payload))
		request.Header.Set("Idempotency-Key", "four-sections-"+format)
		created := httptest.NewRecorder()
		router.ServeHTTP(created, request)
		var result struct {
			Report reportRecord `json:"report"`
		}
		if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &result) != nil {
			t.Fatalf("create %s report: HTTP %d %s", format, created.Code, created.Body.String())
		}
		download := httptest.NewRecorder()
		router.ServeHTTP(download, httptest.NewRequest(http.MethodGet, "/reports/"+result.Report.ID, nil))
		if download.Code != http.StatusOK {
			t.Fatalf("download %s report: HTTP %d", format, download.Code)
		}
		content := download.Body.Bytes()
		if format == "docx" {
			document, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
			if err != nil {
				t.Fatal(err)
			}
			word, err := document.Open("word/document.xml")
			if err != nil {
				t.Fatal(err)
			}
			content, err = io.ReadAll(word)
			word.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, title := range []string{"普通二进制代码缺陷报告", "恶意代码报告", "敏感信息报告", "配置安全报告"} {
			if !bytes.Contains(content, []byte(title)) {
				t.Fatalf("%s missing section %s", format, title)
			}
		}
		if bytes.Contains(content, []byte(secret)) {
			t.Fatalf("%s leaked a sensitive value", format)
		}
	}

}
