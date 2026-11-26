package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"binaryscan.local/backend/internal/comparison"
	"binaryscan.local/backend/internal/config"
	"binaryscan.local/backend/internal/job"
	"binaryscan.local/backend/internal/scanner"
	"binaryscan.local/backend/internal/storage"
	"github.com/gin-gonic/gin"
)

func TestComparisonBatchRunsTwentyIndependentTargets(t *testing.T) {
	s := cleanupTestService(t)
	ctx := t.Context()
	const source = "49000000-0000-4000-8000-000000000001"
	const workerName = "batch-acceptance"
	cleanupBlob(t, s, source)
	cleanupExec(t, s, `INSERT INTO tasks (id, created_by, blob_id, display_name, analysis_mode, status)
		VALUES (?, 1, ?, 'Baseline', 'binary', 'ready')`, source, source)
	targets := make([]string, maxComparisonTargets)
	var missingPath string
	for i := range targets {
		id := fmt.Sprintf("49000000-0000-4000-8000-%012d", i+2)
		blobID := id
		if i == 0 {
			blobID = source
		} else {
			path := cleanupBlob(t, s, id)
			if i == 2 {
				missingPath = path
			}
		}
		cleanupExec(t, s, `INSERT INTO tasks (id, created_by, blob_id, display_name, analysis_mode, status)
			VALUES (?, 1, ?, ?, 'binary', 'ready')`, id, blobID, fmt.Sprintf("Candidate %02d", i+1))
		targets[i] = id
	}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("currentUser", currentUser{ID: 1, Role: "operator"}) })
	router.POST("/tasks/:taskID/comparisons", s.queueComparison)
	router.GET("/tasks/:taskID/comparisons", s.listComparisons)
	request := func(method, key string, payload any, status int, result any) {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, "/tasks/"+source+"/comparisons", strings.NewReader(string(body)))
		req.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
		}
		if result != nil {
			if err := json.Unmarshal(w.Body.Bytes(), result); err != nil {
				t.Fatal(err)
			}
		}
	}
	request(http.MethodPost, "twenty-one", map[string]any{"targetTaskIds": append(targets, "49000000-0000-4000-8000-000000000099")},
		http.StatusBadRequest, nil)
	cleanupCount(t, s, "SELECT COUNT(*) FROM jobs", 0)
	var batch comparisonBatch
	request(http.MethodPost, "twenty", map[string]any{"targetTaskIds": targets}, http.StatusCreated, &batch)
	if len(batch.Items) != maxComparisonTargets {
		t.Fatalf("expected 20 independent candidates: %+v", batch)
	}
	cleanupCount(t, s, "SELECT COUNT(*) FROM jobs WHERE kind='binary_compare' AND status='queued'", maxComparisonTargets)

	repo := job.NewRepository(s.db)
	if err := repo.EnsurePool(ctx, "binary-compare", 1); err != nil {
		t.Fatal(err)
	}
	executor, err := scanner.New(config.Config{Worker: config.Worker{
		BlobRoot: filepath.Join(s.storageRoot, "blobs"), WorkRoot: filepath.Join(s.storageRoot, "work"),
		ArtifactRoot: filepath.Join(s.storageRoot, "artifacts"),
	}}, s.db, repo)
	if err != nil {
		t.Fatal(err)
	}
	// Make one previously eligible candidate unreadable and ensure its peers
	// still reach their own terminal states with unaffected coverage.
	if err := os.Remove(missingPath); err != nil {
		t.Fatal(err)
	}
	runCandidate := func(expectedID string, fails bool) {
		t.Helper()
		claim, err := repo.Claim(ctx, workerName, []job.Kind{job.KindBinaryCompare}, time.Minute)
		if err != nil || claim == nil || claim.RunID != expectedID {
			t.Fatalf("claim comparison %s: %+v, %v", expectedID, claim, err)
		}
		attempt, err := repo.Start(ctx, workerName, *claim)
		if err != nil {
			t.Fatal(err)
		}
		executeErr := executor.Execute(ctx, *claim)
		if (executeErr != nil) != fails {
			t.Fatalf("worker %s, expected failure=%v: %v", expectedID, fails, executeErr)
		}
		outcome := job.Completion{RunStatus: "complete", JobStatus: "succeeded", AttemptStatus: "succeeded"}
		if executeErr != nil {
			outcome = job.Completion{RunStatus: "failed", JobStatus: "failed", AttemptStatus: "failed",
				ErrorCode: "execution_failed", ErrorMessage: executeErr.Error()}
		}
		if err := repo.Complete(ctx, workerName, *claim, attempt, outcome); err != nil {
			t.Fatal(err)
		}
	}
	for i, item := range batch.Items {
		if item.TargetTaskID != targets[i] {
			t.Fatalf("target %d out of order: %s", i, item.TargetTaskID)
		}
		runCandidate(item.ID, i == 2)
	}
	cleanupCount(t, s, "SELECT COUNT(*) FROM jobs WHERE status='succeeded'", maxComparisonTargets-1)
	cleanupCount(t, s, "SELECT COUNT(*) FROM jobs WHERE status='failed'", 1)

	var history struct{ Items []comparisonRun }
	request(http.MethodGet, "", nil, http.StatusOK, &history)
	if len(history.Items) != maxComparisonTargets {
		t.Fatalf("expected 20 visible history items, got %d", len(history.Items))
	}
	for _, item := range history.Items {
		i := item.BatchPosition - 1
		if i < 0 || i >= len(targets) || item.BatchSize != maxComparisonTargets || item.BatchID != batch.BatchID ||
			item.TargetTaskID != targets[i] || item.ID != batch.Items[i].ID {
			t.Fatalf("invalid candidate metadata: %+v", item)
		}
		if i == 2 {
			if item.Status != "failed" || item.Result != nil {
				t.Fatalf("failed candidate: %+v", item)
			}
			continue
		}
		var result comparison.Result
		expectedCoverage := 0.0
		if i == 0 {
			expectedCoverage = 1
		}
		if err := json.Unmarshal(item.Result, &result); err != nil || item.Status != "complete" ||
			result.SourceCoverage != expectedCoverage || result.TargetCoverage != expectedCoverage {
			t.Fatalf("candidate results: %s, %+v, %v", item.Status, result, err)
		}
	}
	if err := os.WriteFile(missingPath, []byte(targets[2]), 0o440); err != nil {
		t.Fatal(err)
	}
	var retry comparisonBatchRun
	request(http.MethodPost, "one-target-retry", map[string]string{"targetTaskId": targets[2]}, http.StatusCreated, &retry)
	runCandidate(retry.ID, false)
	cleanupCount(t, s, "SELECT COUNT(*) FROM jobs WHERE status='succeeded'", maxComparisonTargets)
	cleanupCount(t, s, "SELECT COUNT(*) FROM jobs WHERE status='failed'", 1)
	t.Logf("processed all %d independent Scanner jobs; one failed and succeeded on an isolated retry", maxComparisonTargets)
}

func TestComparisonBatchReplayOwnershipAndCleanup(t *testing.T) {
	s := cleanupTestService(t)
	const source = "47000000-0000-4000-8000-000000000001"
	const first = "47000000-0000-4000-8000-000000000002"
	const second = "47000000-0000-4000-8000-000000000003"
	const foreign = "47000000-0000-4000-8000-000000000004"
	for _, id := range []string{source, first, second, foreign} {
		cleanupBlob(t, s, id)
		owner := 1
		if id == foreign {
			owner = 2
		}
		cleanupExec(t, s, `INSERT INTO tasks (id, created_by, blob_id, display_name, analysis_mode, status)
			VALUES (?, ?, ?, ?, 'binary', 'ready')`, id, owner, id, id)
	}
	owner := currentUser{ID: 1, Role: "operator"}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("currentUser", owner) })
	router.POST("/tasks/:taskID/comparisons", s.queueComparison)
	router.GET("/tasks/:taskID/comparisons", s.listComparisons)
	request := func(method, key, payload string, status int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/tasks/"+source+"/comparisons", strings.NewReader(payload))
		req.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
		}
		return w.Body.String()
	}
	comparisonList := `{"targetTaskIds":["` + first + `","` + second + `"]}`
	request(http.MethodPost, "invalid-batch", `{"targetTaskIds":["`+first+`","`+first+`"]}`, http.StatusBadRequest)
	request(http.MethodPost, "foreign-batch", `{"targetTaskIds":["`+first+`","`+foreign+`"]}`, http.StatusNotFound)
	cleanupCount(t, s, "SELECT COUNT(*) FROM jobs", 0)
	result := request(http.MethodPost, "batch-replay", comparisonList, http.StatusCreated)
	var batch comparisonBatch
	if err := json.Unmarshal([]byte(result), &batch); err != nil || len(batch.Items) != 2 ||
		batch.Items[0].TargetTaskID != first || batch.Items[1].TargetTaskID != second ||
		batch.Items[0].ID == batch.Items[1].ID {
		t.Fatalf("unexpected batch: %s, %v", result, err)
	}
	request(http.MethodPost, "batch-replay", `{"targetTaskId":"`+first+`"}`, http.StatusConflict)
	request(http.MethodPost, "batch-replay", `{"targetTaskIds":["`+second+`","`+first+`"]}`, http.StatusConflict)
	cleanupCount(t, s, "SELECT COUNT(*) FROM jobs WHERE status='queued'", 2)

	// A failed target keeps its own status and can be independently requeued.
	cleanupExec(t, s, "UPDATE runs SET status='failed' WHERE id=?", batch.Items[0].ID)
	var history struct{ Items []comparisonRun }
	if err := json.Unmarshal([]byte(request(http.MethodGet, "", "", http.StatusOK)), &history); err != nil ||
		len(history.Items) != 2 || history.Items[0].BatchID != batch.BatchID || history.Items[1].BatchID != batch.BatchID ||
		history.Items[0].Status == history.Items[1].Status {
		t.Fatalf("invalid batch statuses: %+v, %v", history, err)
	}
	request(http.MethodPost, "retry-failed-target", `{"targetTaskId":"`+first+`"}`, http.StatusCreated)
	requestCleanup(t, s, second, owner, http.StatusNoContent)
	drainCleanup(t, s)
	if replay := request(http.MethodPost, "batch-replay", comparisonList, http.StatusOK); replay != result {
		t.Fatalf("batch replay changed after target deletion: %s, %s", replay, result)
	}
	cleanupCount(t, s, "SELECT COUNT(*) FROM blobs WHERE id='"+second+"'", 1)
	requestCleanup(t, s, source, owner, http.StatusNoContent)
	drainCleanup(t, s)
	cleanupCount(t, s, "SELECT COUNT(*) FROM binary_comparison_batches", 0)
	cleanupCount(t, s, "SELECT COUNT(*) FROM binary_comparison_batch_runs", 0)
	cleanupCount(t, s, "SELECT COUNT(*) FROM blobs WHERE id='"+second+"'", 0)
}

func TestCodeComparisonReadsVerifiedOwnerProjectAndStoresEvidence(t *testing.T) {
	s := cleanupTestService(t)
	const source = "48000000-0000-4000-8000-000000000001"
	const foreign = "48000000-0000-4000-8000-000000000002"
	const project = "48000000-0000-4000-8000-000000000003"
	const run = "48000000-0000-4000-8000-000000000004"
	const node = "48000000-0000-4000-8000-000000000005"
	const blob = "48000000-0000-4000-8000-000000000006"
	cleanupBlob(t, s, blob)
	cleanupExec(t, s, `INSERT INTO tasks (id, created_by, blob_id, display_name, analysis_mode, status)
		VALUES (?, 1, ?, 'Source', 'binary', 'ready'), (?, 2, ?, 'Private', 'binary', 'ready')`, source, blob, foreign, blob)
	cleanupExec(t, s, `INSERT INTO file_nodes (id, task_id, blob_id, logical_path, node_kind)
		VALUES (?, ?, ?, 'source.elf', 'file')`, node, source, blob)
	cleanupExec(t, s, `INSERT INTO runs (id, kind, status, task_id, subject_type, subject_id, idempotency_key)
		VALUES (?, 'native_decompile', 'complete', ?, 'file_node', ?, 'native-fixture')`, run, source, node)
	workspace, err := storage.NewWorkspace(t.TempDir(), run, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Cleanup()
	const profile = `{"type":"header","version":"native-profile-v1","languageId":"x86:LE:64:default","compilerSpecId":"gcc","imageBase":"00400000"}
{"type":"function","name":"processData","entry":"00401000","blocks":[{"start":"00401000","successors":[],"instructions":[{"address":"00401000","mnemonic":"PUSH","length":1},{"address":"00401001","mnemonic":"MOV","length":3},{"address":"00401004","mnemonic":"TEST","length":2},{"address":"00401006","mnemonic":"RET","length":1}]}],"partial":false}
{"type":"summary","functionCount":1,"partial":false,"diagnostics":[]}
`
	if err := workspace.WriteNativeProfile(strings.NewReader(profile)); err != nil {
		t.Fatal(err)
	}
	published, err := workspace.PublishProject(filepath.Join(s.storageRoot, "projects", "native"), project, storage.Manifest{
		RunID: run, InputBlobID: blob, InputSHA256: strings.Repeat("a", 64), Kind: "native",
		Language: "c", Quality: "source", ToolName: "ghidra",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := storage.RemoveTree(s.storageRoot, "projects/native/"+project); err != nil {
			t.Errorf("remove published project fixture: %v", err)
		}
	})
	cleanupExec(t, s, `INSERT INTO source_projects
		(id, task_id, file_node_id, input_blob_id, run_id, source_kind, language, result_quality, root_storage_key, manifest_sha256)
		VALUES (?, ?, ?, ?, ?, 'native', 'c', 'source', ?, ?)`, project, source, node, blob, run, project, published.ManifestSHA256[:])

	owner := currentUser{ID: 1, Role: "operator"}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("currentUser", owner) })
	router.GET("/tasks/:taskID/code-comparison-projects", s.listCodeComparisonProjects)
	router.GET("/tasks/:taskID/code-comparisons", s.listCodeComparisons)
	router.POST("/tasks/:taskID/code-comparisons", s.compareCode)
	request := func(method, id, suffix, payload string, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(method, "/tasks/"+id+"/"+suffix, strings.NewReader(payload)))
		if w.Code != status {
			t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
		}
		return w.Body.String()
	}
	functionList := request(http.MethodGet, source, "code-comparison-projects?projectId="+project+"&q=process", "", http.StatusOK)
	if !strings.Contains(functionList, "processData") {
		t.Fatalf("exported Ghidra function is unavailable: %s", functionList)
	}
	payload := `{"source":{"format":"project","projectId":"` + project + `","entry":"00401000"},"target":
		{"format":"text","tool":"ida","architecture":"x64","content":"PUSH RBP\nMOV RBP,RSP\nTEST EDI,EDI\nRET ; avoid storing raw assembly"}}`
	result := request(http.MethodPost, source, "code-comparisons", payload, http.StatusCreated)
	if !strings.Contains(result, `"sourceCoverage":1`) || !strings.Contains(result, "processData") ||
		strings.Contains(result, "avoid storing raw assembly") {
		t.Fatalf("unexpected comparison evidence: %s", result)
	}
	request(http.MethodPost, source, "code-comparisons", strings.Replace(payload, "x64", "arm64", 1), http.StatusUnprocessableEntity)
	history := request(http.MethodGet, source, "code-comparisons", "", http.StatusOK)
	if !strings.Contains(history, "processData") {
		t.Fatalf("comparison did not persist: %s", history)
	}
	owner.ID = 2
	request(http.MethodGet, source, "code-comparisons", "", http.StatusNotFound)
	request(http.MethodPost, foreign, "code-comparisons", payload, http.StatusNotFound)
	owner.ID = 1
	requestCleanup(t, s, source, owner, http.StatusNoContent)
	drainCleanup(t, s)
	cleanupCount(t, s, "SELECT COUNT(*) FROM code_comparisons", 0)
}
