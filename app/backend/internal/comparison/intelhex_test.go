package comparison

import (
	"strings"
	"testing"
)

func TestCompareIntelHEXAddresses(t *testing.T) {
	// Both streams load 01 02 at the same positions. One uses a different
	// record ordering, and has one extra byte at an unrelated address.
	source := ":020000041234B4\n:020000000102FB\n:00000001FF\n"
	target := ":020000041234B4\n:0100020003FA\n:0100010002FC\n:0100000001FE\n:00000001FF\n"
	got, err := CompareIntelHEX(t.Context(), strings.NewReader(source), strings.NewReader(target))
	if err != nil || got.Status != "complete" || got.MatchedBytes != 2 || got.SourceCoverage != 1 || got.TargetCoverage != 2.0/3 {
		t.Fatalf("unexpected comparison: %+v, %v", got, err)
	}
	conflict := ":0100000001FE\n:0100000002FD\n:00000001FF\n"
	got, err = CompareIntelHEX(t.Context(), strings.NewReader(source), strings.NewReader(conflict))
	if err != nil || got.Status != "conflicting_address" {
		t.Fatalf("unexpected conflicting records: %+v, %v", got, err)
	}
}

func TestCompareIntelHEXWrapsLinearAddress(t *testing.T) {
	source := ":02000004FFFFFC\n:02FFFF000102FD\n:00000001FF\n"
	target := ":02000004FFFFFC\n:01FFFF000100\n:020000040000FA\n:0100000002FD\n:00000001FF\n"
	result, err := CompareIntelHEX(t.Context(), strings.NewReader(source), strings.NewReader(target))
	if err != nil || result.Status != "complete" || result.MatchedBytes != 2 ||
		result.SourceCoverage != 1 || result.TargetCoverage != 1 {
		t.Fatalf("linear wrap mismatch: %+v, %v", result, err)
	}
}
