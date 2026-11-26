package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"binaryscan.local/backend/internal/storage"
)

func TestNativeCheckerEvidenceUsesVerifiedUnambiguousFunctionEntries(t *testing.T) {
	root := t.TempDir()
	workspace, err := storage.NewWorkspace(filepath.Join(root, "staging"), "run-1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Cleanup()
	for _, path := range []string{"00000_00101450.c", "00001_ram_00101451.c"} {
		if err := workspace.WriteFile(path, "c", strings.NewReader("int sample(void) { return 0; }\n")); err != nil {
			t.Fatal(err)
		}
	}
	profile := `{"type":"header","version":"native-profile-v1","languageId":"x86:LE:64:default","compilerSpecId":"gcc","imageBase":"00100000"}
{"type":"function","entry":"00101450","name":"sample","blocks":[],"partial":true}
{"type":"function","entry":"ram:00101451","name":"first","blocks":[],"partial":true}
{"type":"function","entry":"ram_00101451","name":"second","blocks":[],"partial":true}
{"type":"summary","functionCount":3,"partial":true,"diagnostics":["function_detail_incomplete"]}
`
	if err := workspace.WriteNativeProfile(strings.NewReader(profile)); err != nil {
		t.Fatal(err)
	}
	publication, err := workspace.PublishProject(root, "source-project", storage.Manifest{
		RunID: "run-1", Kind: "native", Language: "c", ToolName: "ghidra",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(publication.Root, 0o700) })
	coverage, entries := nativeCheckerEvidence(publication.Root, publication.Manifest)
	if coverage.ProfileStatus != "partial" || coverage.ProfileFunctions != 3 || coverage.LinkedSourceFiles != 1 ||
		len(coverage.UnevaluatedBehavior) == 0 || entries["00000_00101450.c"] != "00101450" || entries["00001_ram_00101451.c"] != "" {
		t.Fatalf("unexpected coverage=%+v entries=%v", coverage, entries)
	}
	publication.Manifest.NativeProfile.SHA256 = strings.Repeat("0", 64)
	coverage, entries = nativeCheckerEvidence(publication.Root, publication.Manifest)
	if coverage.ProfileStatus != "invalid" || len(entries) != 0 {
		t.Fatalf("corrupt profile should not label findings: %+v, %v", coverage, entries)
	}
}

func TestNativeLockOrderCorrelatesSelectedVerifiedObservationsAcrossBatches(t *testing.T) {
	const firstPath, secondPath = "00000_00101000.c", "00001_00101200.c"
	const first, second = "DAT_10000100", "DAT_10000200"
	firstOrder := checkerLockOrder{API: "pthread", First: first, Second: second, Path: firstPath, FirstLine: 1, FirstColumn: 1, Line: 2, Column: 1}
	secondOrder := checkerLockOrder{API: "pthread", First: second, Second: first, Path: secondPath, FirstLine: 1, FirstColumn: 1, Line: 2, Column: 1}
	sources := map[string]checkerSourceEvidence{
		firstPath:  {lines: []string{"pthread_mutex_lock(&" + first + ");", "pthread_mutex_lock(&" + second + ");"}},
		secondPath: {lines: []string{"pthread_mutex_lock(&" + second + ");", "pthread_mutex_lock(&" + first + ");"}},
	}
	entries := map[string]string{firstPath: "00101000", secondPath: "00101200"}
	responses := []checkerResponse{
		{AppliedRuleIDs: []string{nativeLockOrderRule}, LockOrders: []checkerLockOrder{firstOrder}},
		{AppliedRuleIDs: []string{nativeLockOrderRule}, LockOrders: []checkerLockOrder{secondOrder, secondOrder}},
	}
	findings, selected, limited := nativeLockFindings(responses, sources, entries, 100)
	if len(findings) != 1 || !selected || limited || findings[0].RuleID != nativeLockOrderRule || findings[0].Path != secondPath {
		t.Fatalf("unexpected lock findings=%+v selected=%t limited=%t", findings, selected, limited)
	}
	findings, _, limited = nativeLockFindings(responses, sources, entries, 0)
	if len(findings) != 0 || !limited {
		t.Fatalf("result limit not applied: findings=%v limited=%t", findings, limited)
	}
	entries[secondPath] = entries[firstPath]
	if findings, _, _ := nativeLockFindings(responses, sources, entries, 100); len(findings) != 0 {
		t.Fatalf("same recovered function must not be correlated: %v", findings)
	}
	entries[secondPath] = "00101200"
	responses[0].LockOrders[0].FirstLine = 2
	if findings, _, _ := nativeLockFindings(responses, sources, entries, 100); len(findings) != 0 {
		t.Fatalf("invalid first source location must not be correlated: %v", findings)
	}
	responses[0].LockOrders[0] = firstOrder
	responses[0].AppliedRuleIDs = nil
	if findings, _, _ := nativeLockFindings(responses, sources, entries, 100); len(findings) != 0 {
		t.Fatalf("unselected evidence must not be correlated: %v", findings)
	}
}
