package scanner

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"binaryscan.local/backend/internal/deepscan"
	"binaryscan.local/backend/internal/job"
)

func (e *Executor) deepScan(ctx context.Context, claim job.Claim) error {
	var subject subject
	err := e.db.QueryRowContext(ctx, `SELECT r.task_id, f.logical_path, b.storage_key, f.detected_format
		FROM runs r
		JOIN tasks t ON t.id = r.task_id AND t.deleted_at IS NULL
		JOIN file_nodes f ON f.id = r.subject_id AND f.task_id = t.id
		JOIN blobs b ON b.id = f.blob_id AND b.state = 'ready' AND b.deleted_at IS NULL
		WHERE r.id = ? AND r.kind = 'deep_scan' AND r.subject_type = 'file_node'`, claim.RunID).Scan(
		&subject.taskID, &subject.logicalPath, &subject.storageKey, &subject.detectedFormat)
	if err != nil {
		return fmt.Errorf("load deep scan input: %w", err)
	}
	filename, err := e.blobPath(subject.storageKey)
	if err != nil {
		return err
	}
	unlock, err := e.blobs.LockPublication(ctx, false)
	if err != nil {
		return err
	}
	defer unlock()
	work, err := os.MkdirTemp(e.cfg.Worker.WorkRoot, "deep-scan-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	execution, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	result, err := deepscan.Scan(execution, filename, subject.logicalPath, subject.detectedFormat, work,
		deepscan.Limits{Bytes: min(e.cfg.Worker.ArchiveMaxBytes, 4<<30), Files: min(e.cfg.Worker.ArchiveMaxFiles, 3000), Depth: 5})
	if err != nil {
		return err
	}
	if len(result.Components) != 0 {
		if err := e.scanDeepAdvisories(execution, work, &result); err != nil {
			result.AddDiagnostic("offline_advisory_scan_unavailable")
		}
	}
	body, err := json.Marshal(result)
	for err == nil && len(body) > 8<<20 && (len(result.Members) > 1 || len(result.Components) > 0) {
		result.AddDiagnostic("result_size_limit")
		result.ComponentsComplete = false
		result.Members = result.Members[:max(1, len(result.Members)/2)]
		result.Components = result.Components[:len(result.Components)/2]
		body, err = json.Marshal(result)
	}
	if err != nil {
		return err
	}
	return e.jobs.WithFence(ctx, claim, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO deep_scan_results (run_id, result) VALUES (?, ?)
			ON DUPLICATE KEY UPDATE result = VALUES(result)`, claim.RunID, body); err != nil {
			return fmt.Errorf("publish deep scan result: %w", err)
		}
		quality := "inventory"
		if result.Partial {
			quality = "partial_inventory"
		}
		if _, err := tx.ExecContext(ctx, `UPDATE runs SET tool_name = 'binaryscan-deep-scan',
			tool_version = ?, result_quality = ? WHERE id = ?`, deepscan.Version, quality, claim.RunID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO task_events (task_id, event_type, message)
			VALUES (?, 'deep_scan.complete', ?)`, subject.taskID,
			fmt.Sprintf("深度扫描已记录 %d 个成员和 %d 个组件", len(result.Members), len(result.Components)))
		return err
	})
}

func (e *Executor) scanDeepAdvisories(ctx context.Context, work string, result *deepscan.Result) error {
	cache, err := prepareTrivyCache(e.cfg.Worker.TrivyCacheRoot, work)
	if err != nil {
		return err
	}
	sbomPath := filepath.Join(work, "components.cdx.json")
	sbom, err := os.OpenFile(sbomPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	writeErr := result.WriteSBOM(sbom)
	if err := errors.Join(writeErr, sbom.Close()); err != nil {
		return err
	}
	reportPath := filepath.Join(work, "advisories.json")
	command := exec.CommandContext(ctx, e.cfg.Worker.TrivyPath, "sbom", "--scanners", "vuln",
		"--format", "json", "--output", reportPath, "--cache-dir", cache, "--skip-db-update",
		"--skip-java-db-update", "--offline-scan", "--list-all-pkgs", "--no-progress", sbomPath)
	command.Dir = work
	if err := command.Run(); err != nil {
		return err
	}
	report, err := os.Open(reportPath)
	if err != nil {
		return err
	}
	defer report.Close()
	info, err := report.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxTrivyReportBytes {
		return fmt.Errorf("invalid deep scan advisory report")
	}
	return result.ApplyAdvisories(io.LimitReader(report, maxTrivyReportBytes))
}
