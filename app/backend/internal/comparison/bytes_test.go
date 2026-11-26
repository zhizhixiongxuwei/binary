package comparison

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"testing"
)

func TestCompareResynchronizesAfterInsertion(t *testing.T) {
	source := make([]byte, 4<<20)
	rng := rand.NewChaCha8([32]byte{7})
	_, _ = rng.Read(source)
	target := append([]byte("inserted bytes"), source...)

	got, err := Compare(t.Context(), bytes.NewReader(source), bytes.NewReader(target))
	if err != nil {
		t.Fatal(err)
	}
	if got.Identical || got.SourceCoverage < 0.9 || got.SourceCoverage > 1 || got.TargetCoverage >= got.SourceCoverage {
		t.Fatalf("unexpected comparison: %+v", got)
	}
	for _, match := range got.Matches {
		if !bytes.Equal(source[match.SourceOffset:match.SourceOffset+int64(match.SizeBytes)],
			target[match.TargetOffset:match.TargetOffset+int64(match.SizeBytes)]) {
			t.Fatalf("match does not locate equal bytes: %+v", match)
		}
	}
	if len(got.Matches) == 0 {
		t.Fatal("comparison did not return matching locations")
	}
}

func TestCompareDoesNotDoubleCountRepeatedChunks(t *testing.T) {
	source := bytes.Repeat([]byte{0}, maxChunkBytes)
	target := bytes.Repeat([]byte{0}, maxChunkBytes*4)
	got, err := Compare(t.Context(), bytes.NewReader(source), bytes.NewReader(target))
	if err != nil {
		t.Fatal(err)
	}
	if got.Identical || got.MatchedBytes != int64(len(source)) || got.SourceCoverage != 1 || got.TargetCoverage != 0.25 {
		t.Fatalf("unexpected comparison: %+v", got)
	}
}

func TestCompareIdentityNonMatchAndCancellation(t *testing.T) {
	got, err := Compare(t.Context(), bytes.NewBufferString("equal"), bytes.NewBufferString("equal"))
	if err != nil || !got.Identical || got.MatchedBytes != 5 || got.SourceCoverage != 1 {
		t.Fatalf("identical input: %+v, %v", got, err)
	}
	got, err = Compare(t.Context(), bytes.NewBufferString("one"), bytes.NewBufferString("two"))
	if err != nil || got.Identical || got.MatchedBytes != 0 || len(got.Matches) != 0 {
		t.Fatalf("different input: %+v, %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = Compare(ctx, bytes.NewBufferString("one"), bytes.NewBufferString("two"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: %v", err)
	}
}
