package app

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"binaryscan.local/backend/internal/config"
	"binaryscan.local/backend/internal/deepscan"
	"binaryscan.local/backend/internal/job"
	"binaryscan.local/backend/internal/scanner"
	"github.com/gin-gonic/gin"
)

func TestDeepScanQueueExecuteAndRead(t *testing.T) {
	s := cleanupTestService(t)
	ctx := t.Context()
	var content bytes.Buffer
	archive := zip.NewWriter(&content)
	for name, body := range map[string]string{
		"META-INF/MANIFEST.MF":                          "Manifest-Version: 1.0\n",
		"META-INF/maven/example/library/pom.properties": "groupId=example\nartifactId=library\nversion=1\n",
		"META-INF/maven/example/library/pom.xml":        "<project><licenses><license><name>MIT</name></license></licenses></project>",
	} {
		entry, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	blob, err := s.blobs.Ingest(bytes.NewReader(content.Bytes()), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	cleanupExec(t, s, `INSERT INTO blobs (id, sha256, size_bytes, storage_key) VALUES ('jar-blob', ?, ?, ?)`, blob.SHA256[:], blob.SizeBytes, blob.StorageKey)
	cleanupTask(t, s, "jar-task", "jar-blob", "", "binary")
	cleanupExec(t, s, `UPDATE file_nodes SET detected_format = 'jar' WHERE id = 'file-jar-task'`)

	owner := currentUser{ID: 1, Role: "operator"}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("currentUser", owner) })
	const endpoint = "/tasks/:taskID/files/:fileID/deep-scan"
	router.POST(endpoint, s.queueDeepScan)
	router.GET(endpoint, s.getDeepScan)
	send := func(method string, expected int) []byte {
		t.Helper()
		response := httptest.NewRecorder()
		request := httptest.NewRequest(method, "/tasks/jar-task/files/file-jar-task/deep-scan", nil)
		request.Header.Set("Idempotency-Key", "deep-scan-fixture")
		router.ServeHTTP(response, request)
		if response.Code != expected {
			t.Fatalf("%s deep scan got %d, want %d: %s", method, response.Code, expected, response.Body.String())
		}
		return response.Body.Bytes()
	}
	owner.ID = 2
	send(http.MethodPost, http.StatusNotFound)
	owner.ID = 1
	send(http.MethodGet, http.StatusOK)
	send(http.MethodPost, http.StatusCreated)
	send(http.MethodPost, http.StatusOK)

	repo := job.NewRepository(s.db)
	if err := repo.EnsurePool(ctx, "deep-scan", 1); err != nil {
		t.Fatal(err)
	}
	claim, err := repo.Claim(ctx, "test-worker", []job.Kind{job.KindDeepScan}, time.Minute)
	if err != nil || claim == nil {
		t.Fatalf("claim deep scan: %v", err)
	}
	attempt, err := repo.Start(ctx, "test-worker", *claim)
	if err != nil {
		t.Fatal(err)
	}
	executor, err := scanner.New(config.Config{Worker: config.Worker{
		BlobRoot: filepath.Join(s.storageRoot, "blobs"), WorkRoot: filepath.Join(s.storageRoot, "work"),
		ArtifactRoot: filepath.Join(s.storageRoot, "artifacts"), TrivyCacheRoot: filepath.Join(s.storageRoot, "missing-advisories"),
		ArchiveMaxBytes: 1 << 20, ArchiveMaxFiles: 100,
	}}, s.db, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := executor.Execute(ctx, *claim); err != nil {
		t.Fatal(err)
	}
	if err := repo.Complete(ctx, "test-worker", *claim, attempt, job.Completion{
		RunStatus: "complete", JobStatus: "succeeded", AttemptStatus: "succeeded",
	}); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Run struct {
			Status string
			Result deepscan.Result
		}
	}
	if err := json.Unmarshal(send(http.MethodGet, http.StatusOK), &payload); err != nil {
		t.Fatal(err)
	}
	result := payload.Run.Result
	if payload.Run.Status != "complete" || !result.Partial || len(result.Components) != 1 ||
		result.Components[0].PURL != "pkg:maven/example/library@1" || !result.Components[0].LicensesComplete ||
		result.Components[0].VulnerabilitiesComplete {
		t.Fatalf("published deep scan = %+v", payload)
	}
}
