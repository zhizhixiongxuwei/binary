package app

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestQueuedComparisonOwnsTargetBlobUntilSourceCleanup(t *testing.T) {
	s := cleanupTestService(t)
	const sourceID = "46000000-0000-4000-8000-000000000001"
	const targetID = "46000000-0000-4000-8000-000000000002"
	const privateID = "46000000-0000-4000-8000-000000000003"

	cleanupBlob(t, s, "comparison-source")
	targetPath := cleanupBlob(t, s, "comparison-target")
	cleanupExec(t, s, `INSERT INTO tasks (id, created_by, blob_id, display_name, analysis_mode, status)
		VALUES (?, 1, 'comparison-source', 'Source', 'binary', 'ready'),
		(?, 1, 'comparison-target', 'Target', 'binary', 'ready'),
		(?, 2, 'comparison-source', 'Private', 'binary', 'ready')`, sourceID, targetID, privateID)

	owner := currentUser{ID: 1, Role: "operator"}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("currentUser", owner) })
	router.POST("/tasks/:taskID/comparisons", s.queueComparison)
	router.GET("/tasks/:taskID/comparisons", s.listComparisons)
	router.GET("/tasks/:taskID/comparison-candidates", s.listComparisonCandidates)
	request := func(method, suffix, target, key string, want int) *httptest.ResponseRecorder {
		t.Helper()
		var payload string
		if target != "" {
			payload = `{"targetTaskId":"` + target + `"}`
		}
		req := httptest.NewRequest(method, "/tasks/"+sourceID+"/"+suffix, strings.NewReader(payload))
		req.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("status=%d, want %d: %s", w.Code, want, w.Body)
		}
		return w
	}

	candidates := request(http.MethodGet, "comparison-candidates", "", "", http.StatusOK)
	if !strings.Contains(candidates.Body.String(), targetID) || strings.Contains(candidates.Body.String(), privateID) {
		t.Fatalf("unexpected comparison candidates: %s", candidates.Body)
	}
	request(http.MethodPost, "comparisons", privateID, "private-test", http.StatusNotFound)
	created := request(http.MethodPost, "comparisons", targetID, "replay-test", http.StatusCreated)
	replayed := request(http.MethodPost, "comparisons", targetID, "replay-test", http.StatusOK)
	if created.Body.String() != replayed.Body.String() {
		t.Fatalf("idempotency changed response: %s != %s", created.Body, replayed.Body)
	}
	request(http.MethodPost, "comparisons", privateID, "replay-test", http.StatusConflict)

	history := request(http.MethodGet, "comparisons", "", "", http.StatusOK)
	var decoded struct{ Items []comparisonRun }
	if err := json.Unmarshal(history.Body.Bytes(), &decoded); err != nil ||
		len(decoded.Items) != 1 || decoded.Items[0].Status != "queued" || decoded.Items[0].Result != nil {
		t.Fatalf("queued history: %s, %v", history.Body, err)
	}
	for _, viewer := range []uint64{1, 2} {
		var file bytes.Buffer
		if err := s.writeProjectExport(t.Context(), &file, sourceID, viewer); err != nil {
			t.Fatal(err)
		}
		archive, err := zip.NewReader(bytes.NewReader(file.Bytes()), int64(file.Len()))
		if err != nil {
			t.Fatal(err)
		}
		metadata, err := archive.Open("metadata/binary-comparisons.json")
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(metadata)
		_ = metadata.Close()
		if err != nil || bytes.Contains(content, []byte(targetID)) != (viewer == owner.ID) {
			t.Fatalf("private comparison export visibility for user %d: %s, %v", viewer, content, err)
		}
	}

	requestCleanup(t, s, targetID, owner, http.StatusNoContent)
	drainCleanup(t, s)
	if _, err := os.Stat(targetPath); err != nil {
		t.Fatalf("queued comparison lost target blob: %v", err)
	}
	request(http.MethodPost, "comparisons", targetID, "replay-test", http.StatusOK)

	requestCleanup(t, s, sourceID, owner, http.StatusNoContent)
	drainCleanup(t, s)
	if _, err := os.Stat(targetPath); !os.IsNotExist(err) {
		t.Fatalf("compare target was not collected: %v", err)
	}
}
