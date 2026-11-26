package extract

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"binaryscan.local/backend/internal/filetype"
)

func TestWindowsAndLHAToolArchiveFixtures(t *testing.T) {
	root := os.Getenv("BINARYSCAN_TEST_EXTENDED_ARCHIVES")
	if root == "" {
		t.Skip("set BINARYSCAN_TEST_EXTENDED_ARCHIVES to generated fixture.msi, fixture.chm and fixture.lzh directory")
	}
	const needle = "Benign binaryscan format fixture."
	for _, sample := range []struct{ filename, format string }{
		{"fixture.lzh", "lha"}, {"fixture.chm", "chm"}, {"fixture.msi", "msi"},
	} {
		t.Run(sample.format, func(t *testing.T) {
			name := filepath.Join(root, sample.filename)
			detected, err := filetype.Detect(name, sample.filename)
			if err != nil || detected.Format != sample.format {
				t.Fatalf("detect %s = %+v, %v", sample.filename, detected, err)
			}
			found := false
			var listed []string
			find := func(entry Entry, reader io.Reader) error {
				body, err := io.ReadAll(io.LimitReader(reader, 1<<20))
				listed = append(listed, fmt.Sprintf("%s (%d B)", entry.Name, len(body)))
				found = found || bytes.Contains(body, []byte(needle))
				return err
			}
			err = Walk(t.Context(), name, sample.filename, sample.format, 100, func(entry Entry, reader io.Reader) error {
				if sample.format != "msi" {
					return find(entry, reader)
				}
				body, err := io.ReadAll(io.LimitReader(reader, 1<<20))
				listed = append(listed, fmt.Sprintf("%s (%d B)", entry.Name, len(body)))
				found = found || bytes.Contains(body, []byte(needle))
				if err != nil || !bytes.HasPrefix(body, []byte("MSCF")) {
					return err
				}
				child := filepath.Join(t.TempDir(), "member.cab")
				if err := os.WriteFile(child, body, 0o600); err != nil {
					return err
				}
				if err := Walk(t.Context(), child, entry.Name, "cab", 20, find); err != nil {
					return fmt.Errorf("read cabinet %s: %w", entry.Name, err)
				}
				return nil
			})
			if err != nil || !found {
				t.Fatalf("read fixture payload: found=%t, err=%v, listed=%v", found, err, listed)
			}
		})
	}
}
