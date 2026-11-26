package scanner

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"binaryscan.local/backend/internal/comparison"
	"binaryscan.local/backend/internal/filetype"
	"binaryscan.local/backend/internal/job"
)

// Keep two recently used baselines per Scanner process. SHA-256 binds a cached
// profile to the immutable stored blob, even when batch jobs interleave.
type comparisonSourceCache struct {
	mu       sync.Mutex
	profiles [2]*comparison.ByteProfile
}

func (cache *comparisonSourceCache) get(ctx context.Context, filename, digest string) (*comparison.ByteProfile, error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for index, profile := range cache.profiles {
		if profile != nil && strings.EqualFold(profile.Input.SHA256, digest) {
			cache.profiles[0], cache.profiles[index] = profile, cache.profiles[0]
			return profile, nil
		}
	}
	source, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	profile, err := comparison.BuildByteProfile(ctx, source)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(profile.Input.SHA256, digest) {
		return nil, errors.New("comparison source SHA-256 differs from stored metadata")
	}
	cache.profiles[1], cache.profiles[0] = cache.profiles[0], profile
	return profile, nil
}

func (e *Executor) compare(ctx context.Context, claim job.Claim) error {
	var sourceKey, targetKey, sourceDigest, targetDigest, sourceFormat string
	err := e.db.QueryRowContext(ctx, `SELECT source.storage_key, target.storage_key, HEX(source.sha256), HEX(target.sha256), COALESCE(t.detected_format, '')
		FROM binary_comparisons c
		JOIN runs r ON r.id = c.run_id
		JOIN tasks t ON t.id = r.task_id AND t.deleted_at IS NULL
		JOIN blobs source ON source.id = t.blob_id AND source.state = 'ready' AND source.deleted_at IS NULL
		JOIN blobs target ON target.id = c.target_blob_id AND target.state = 'ready' AND target.deleted_at IS NULL
		WHERE c.run_id = ?`, claim.RunID).Scan(&sourceKey, &targetKey, &sourceDigest, &targetDigest, &sourceFormat)
	if err != nil {
		return fmt.Errorf("load comparison inputs: %w", err)
	}
	sourcePath, err := e.blobPath(sourceKey)
	if err != nil {
		return err
	}
	targetPath, err := e.blobPath(targetKey)
	if err != nil {
		return err
	}
	target, err := os.Open(targetPath)
	if err != nil {
		return err
	}
	defer target.Close()

	compareCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	profile, err := e.comparisonSources.get(compareCtx, sourcePath, sourceDigest)
	if err != nil {
		return fmt.Errorf("index comparison baseline: %w", err)
	}
	result, err := profile.Compare(compareCtx, target)
	if err != nil {
		return fmt.Errorf("compare stored binary inputs: %w", err)
	}
	if !strings.EqualFold(result.Target.SHA256, targetDigest) {
		return errors.New("comparison target SHA-256 differs from stored metadata")
	}
	if sourceFormat == "intel-hex" {
		var header [16]byte
		count, err := target.ReadAt(header[:], 0)
		if (err == nil || errors.Is(err, io.EOF)) && filetype.HasIntelHEXRecordPrefix(header[:count]) {
			result.IntelHEX = compareAddressCoverage(compareCtx, sourcePath, io.NewSectionReader(target, 0, result.Target.SizeBytes))
		}
	}
	body, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode comparison result: %w", err)
	}
	return e.jobs.WithFence(ctx, claim, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE binary_comparisons SET result = ? WHERE run_id = ?`, body, claim.RunID); err != nil {
			return fmt.Errorf("publish comparison result: %w", err)
		}
		_, err := tx.ExecContext(ctx, `UPDATE runs SET tool_name = 'binaryscan-byte-comparison',
			tool_version = ?, result_quality = 'byte_level' WHERE id = ?`, comparison.Version, claim.RunID)
		return err
	})
}

func compareAddressCoverage(ctx context.Context, sourcePath string, target io.Reader) *comparison.IntelHEXResult {
	source, err := os.Open(sourcePath)
	if err != nil {
		return &comparison.IntelHEXResult{Status: "unavailable"}
	}
	defer source.Close()
	result, err := comparison.CompareIntelHEX(ctx, source, target)
	if err != nil {
		return &comparison.IntelHEXResult{Status: "unavailable"}
	}
	return &result
}
