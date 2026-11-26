package app

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"binaryscan.local/backend/internal/filetype"
	"github.com/gin-gonic/gin"
)

func TestAnalysisOptionsExposeSupportedAndNotApplicableModes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		format    string
		supported map[string]bool
	}{
		{format: "jar", supported: map[string]bool{"binary": true, "archive": true, "container": false}},
		{format: "raw", supported: map[string]bool{"binary": true}},
		{format: "intel-hex", supported: map[string]bool{"binary": true}},
		{format: "war", supported: map[string]bool{"binary": true, "archive": true}},
		{format: "docker-tar", supported: map[string]bool{"binary": false, "archive": true, "container": true}},
		{format: "iso9660", supported: map[string]bool{"binary": false, "archive": true, "container": false}},
		{format: "ext4", supported: map[string]bool{"binary": false, "archive": true, "container": false}},
	}
	for _, test := range tests {
		options := analysisOptions(test.format)
		if len(options) != 3 {
			t.Fatalf("analysisOptions(%q) returned %d options, want 3", test.format, len(options))
		}
		for _, option := range options {
			want := test.supported[option.Mode]
			if option.Supported != want {
				t.Errorf("analysisOptions(%q)[%q].Supported = %v, want %v", test.format, option.Mode, option.Supported, want)
			}
			if !option.Supported && option.Reason == "" {
				t.Errorf("analysisOptions(%q)[%q] has no not-applicable reason", test.format, option.Mode)
			}
		}
	}

	if message := unsupportedAnalysisMessage(filetype.AnalysisModeContainer, "ext4"); message == "" {
		t.Fatal("container not-applicable message is empty")
	}
}

func TestRawUploadSession(t *testing.T) {
	s := cleanupTestService(t)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("currentUser", currentUser{ID: 1, Role: "operator"}) })
	router.POST("/uploads", s.createUpload)
	router.PUT("/uploads/:uploadID/parts/:partNumber", s.putUploadPart)
	router.POST("/uploads/:uploadID/complete", s.completeUpload)
	router.POST("/uploads/:uploadID/tasks", s.createUploadTask)

	request := func(t *testing.T, method, path, body string, headers map[string]string, expected int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		router.ServeHTTP(w, r)
		if w.Code != expected {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, w.Code, expected, w.Body.String())
		}
		return w.Body.Bytes()
	}
	for _, test := range []struct {
		name, body, format string
		allowRaw           bool
	}{
		{name: "disabled", body: "binary\x00bytes"},
		{name: "enabled", body: "binary\x00bytes", allowRaw: true, format: "raw"},
		{name: "elf", body: "\x7fELF\x02", allowRaw: true, format: "elf64"},
		{name: "damaged_zip", body: "PK\x03\x04broken", allowRaw: true},
		{name: "damaged_hex", body: ":00000001F0\n", allowRaw: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			headers := map[string]string{"Idempotency-Key": test.name}
			metadata := createUploadRequest{Filename: test.name + ".bin", Size: int64(len(test.body)), ContentType: "application/octet-stream", AllowRaw: test.allowRaw}
			body, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			var session uploadSessionResponse
			if err := json.Unmarshal(request(t, http.MethodPost, "/uploads", string(body), headers, http.StatusCreated), &session); err != nil {
				t.Fatal(err)
			}
			if session.ID == "" || session.AllowRaw != test.allowRaw {
				t.Fatalf("unexpected creation session: %+v", session)
			}
			request(t, http.MethodPost, "/uploads", string(body), headers, http.StatusOK)
			metadata.AllowRaw = !test.allowRaw
			changed, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			request(t, http.MethodPost, "/uploads", string(changed), headers, http.StatusConflict)
			path := "/uploads/" + session.ID
			request(t, http.MethodPut, path+"/parts/1", test.body, map[string]string{
				"Content-Range":  fmt.Sprintf("bytes 0-%d/%d", len(test.body)-1, len(test.body)),
				"X-Chunk-SHA256": fmt.Sprintf("%x", sha256.Sum256([]byte(test.body))),
			}, http.StatusNoContent)
			if test.format == "" {
				request(t, http.MethodPost, path+"/complete", "", nil, http.StatusUnprocessableEntity)
				return
			}
			if err := json.Unmarshal(request(t, http.MethodPost, path+"/complete", "", nil, http.StatusOK), &session); err != nil {
				t.Fatal(err)
			}
			if session.DetectedFormat != test.format || session.DetectedCategory != "binary" || session.AllowRaw != test.allowRaw {
				t.Fatalf("unexpected completed session: %+v", session)
			}
			var task uploadTaskResponse
			if err := json.Unmarshal(request(t, http.MethodPost, path+"/tasks", `{"analysis_mode":"binary"}`, headers, http.StatusCreated), &task); err != nil {
				t.Fatal(err)
			}
			if !task.Supported || task.TaskID == "" || task.Status != "ready" {
				t.Fatalf("unexpected binary task: %+v", task)
			}
		})
	}
}

func TestParseContentRange(t *testing.T) {
	t.Parallel()
	value, err := parseContentRange("bytes 8388608-8388617/8388618")
	if err != nil {
		t.Fatalf("parse valid range: %v", err)
	}
	if value.Start != 8388608 || value.End != 8388617 || value.Total != 8388618 {
		t.Fatalf("unexpected range: %#v", value)
	}
	for _, input := range []string{"", "items 0-1/2", "bytes */2", "bytes 2-1/3", "bytes 0-2/2"} {
		if _, err := parseContentRange(input); err == nil {
			t.Fatalf("expected %q to be rejected", input)
		}
	}
}

func TestValidateUploadPartsRequiresExactSequence(t *testing.T) {
	t.Parallel()
	parts := []storedUploadPart{
		{Number: 1, Offset: 0, Size: uploadPartSize},
		{Number: 2, Offset: uploadPartSize, Size: 7},
	}
	if err := validateUploadParts(parts, uploadPartSize+7); err != nil {
		t.Fatalf("validate exact sequence: %v", err)
	}
	parts[1].Offset++
	if err := validateUploadParts(parts, uploadPartSize+7); err == nil {
		t.Fatal("expected a gap to be rejected")
	}
}

func TestVerifyUploadPartDetectsTampering(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	path := filepath.Join(directory, "part")
	body := []byte("immutable upload part")
	if err := os.WriteFile(path, body, 0o400); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	part := storedUploadPart{Size: int64(len(body)), SHA256: digest}
	if err := verifyUploadPart(path, part); err != nil {
		t.Fatalf("verify valid part: %v", err)
	}
	part.SHA256[0] ^= 0xff
	if err := verifyUploadPart(path, part); err == nil {
		t.Fatal("expected digest mismatch")
	}
}

func TestCanonicalUUIDRejectsPathMaterial(t *testing.T) {
	t.Parallel()
	if !canonicalUUID("11111111-1111-4111-8111-111111111111") {
		t.Fatal("canonical UUID rejected")
	}
	for _, value := range []string{"../upload", "11111111-1111-4111-8111-11111111111g", "11111111111141118111111111111111"} {
		if canonicalUUID(value) {
			t.Fatalf("unsafe identifier accepted: %q", value)
		}
	}
}

func TestUploadAPIStatusExposesDurableAssembly(t *testing.T) {
	t.Parallel()
	record := uploadRecord{
		Status:            "open",
		ExpiresAt:         time.Now().UTC().Add(time.Hour),
		ReceivedSize:      1,
		AssemblyStartedAt: sql.NullTime{Time: time.Now().UTC(), Valid: true},
		AssemblyToken:     sql.NullString{String: "token", Valid: true},
	}
	if status := uploadAPIStatus(record); status != "assembling" {
		t.Fatalf("status = %q, want assembling", status)
	}
	record.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	if status := uploadAPIStatus(record); status != "assembling" {
		t.Fatalf("expired active assembly status = %q, want assembling", status)
	}
	record.ExpiresAt = time.Now().UTC().Add(time.Hour)
	record.AssemblyStartedAt.Time = time.Now().UTC().Add(-uploadAssemblyStale - time.Minute)
	if status := uploadAPIStatus(record); status != "uploading" {
		t.Fatalf("stale assembly status = %q, want uploading", status)
	}
}

func TestReplaceUploadPartRepairsExistingFile(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	destination := filepath.Join(directory, "part")
	temporary := filepath.Join(directory, "replacement")
	if err := os.WriteFile(destination, []byte("corrupt"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(temporary, []byte("repaired"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replaceUploadPart(temporary, destination); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "repaired" {
		t.Fatalf("replacement body = %q", body)
	}
}
