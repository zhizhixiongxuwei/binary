package comparison

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
)

const (
	Version       = "content-defined-chunks-v1"
	MaxInputBytes = 2 << 30
	minChunkBytes = 16 << 10
	maxChunkBytes = 256 << 10
	chunkMask     = (1 << 16) - 1
	maxEvidence   = 32
)

type Input struct {
	SizeBytes int64  `json:"sizeBytes"`
	SHA256    string `json:"sha256"`
}

type Match struct {
	SourceOffset int64 `json:"sourceOffset"`
	TargetOffset int64 `json:"targetOffset"`
	SizeBytes    int   `json:"sizeBytes"`
}

type Result struct {
	Version        string          `json:"version"`
	Source         Input           `json:"source"`
	Target         Input           `json:"target"`
	Identical      bool            `json:"identical"`
	MatchedBytes   int64           `json:"matchedBytes"`
	SourceCoverage float64         `json:"sourceCoverage"`
	TargetCoverage float64         `json:"targetCoverage"`
	Matches        []Match         `json:"matches"`
	IntelHEX       *IntelHEXResult `json:"intelHex,omitempty"`
}

type chunkKey struct {
	digest [sha256.Size]byte
	size   int
}

// ByteProfile is an immutable index of the baseline's content-defined chunks.
type ByteProfile struct {
	Input   Input
	offsets map[chunkKey][]int64
}

func BuildByteProfile(ctx context.Context, source io.Reader) (*ByteProfile, error) {
	profile := &ByteProfile{offsets: make(map[chunkKey][]int64)}
	input, err := walkChunks(ctx, source, func(key chunkKey, offset int64) {
		profile.offsets[key] = append(profile.offsets[key], offset)
	})
	if err != nil {
		return nil, err
	}
	profile.Input = input
	return profile, nil
}

// Compare uses content-defined chunk boundaries so local insertions do not
// invalidate all following offsets. Each occurrence is matched at most once.
func Compare(ctx context.Context, source, target io.Reader) (Result, error) {
	profile, err := BuildByteProfile(ctx, source)
	if err != nil {
		return Result{}, err
	}
	return profile.Compare(ctx, target)
}

func (p *ByteProfile) Compare(ctx context.Context, target io.Reader) (Result, error) {
	result := Result{Version: Version, Source: p.Input, Matches: make([]Match, 0, maxEvidence)}
	consumed := make(map[chunkKey]int)
	input, err := walkChunks(ctx, target, func(key chunkKey, offset int64) {
		positions := p.offsets[key]
		index := consumed[key]
		if index >= len(positions) {
			return
		}
		consumed[key] = index + 1
		result.MatchedBytes += int64(key.size)
		if len(result.Matches) < maxEvidence {
			result.Matches = append(result.Matches, Match{
				SourceOffset: positions[index], TargetOffset: offset, SizeBytes: key.size,
			})
		}
	})
	if err != nil {
		return Result{}, err
	}
	result.Target = input
	result.Identical = result.Source == result.Target
	result.SourceCoverage = float64(result.MatchedBytes) / float64(result.Source.SizeBytes)
	result.TargetCoverage = float64(result.MatchedBytes) / float64(result.Target.SizeBytes)
	return result, nil
}

func walkChunks(ctx context.Context, source io.Reader, visit func(chunkKey, int64)) (Input, error) {
	fileHash := sha256.New()
	buffer := make([]byte, 128<<10)
	chunk := make([]byte, 0, maxChunkBytes)
	limited := io.LimitReader(source, MaxInputBytes+1)
	var size, offset int64
	var rolling uint64
	flush := func() {
		visit(chunkKey{digest: sha256.Sum256(chunk), size: len(chunk)}, offset)
		offset += int64(len(chunk))
		chunk = chunk[:0]
		rolling = 0
	}
	for {
		if err := ctx.Err(); err != nil {
			return Input{}, err
		}
		count, err := io.ReadFull(limited, buffer)
		size += int64(count)
		if size > MaxInputBytes {
			return Input{}, errors.New("comparison input exceeds 2 GiB")
		}
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return Input{}, err
		}
		fileHash.Write(buffer[:count])
		for _, value := range buffer[:count] {
			chunk = append(chunk, value)
			rolling = (rolling << 1) + gear[value]
			if len(chunk) >= minChunkBytes && (rolling&chunkMask == 0 || len(chunk) == maxChunkBytes) {
				flush()
			}
		}
		if err != nil {
			break
		}
	}
	if size == 0 {
		return Input{}, errors.New("comparison input is empty")
	}
	if len(chunk) > 0 {
		flush()
	}
	return Input{SizeBytes: size, SHA256: hex.EncodeToString(fileHash.Sum(nil))}, nil
}

// Fixed SplitMix64 values make chunking reproducible across runs and CPUs.
var gear = func() [256]uint64 {
	var values [256]uint64
	var state uint64
	for i := range values {
		state += 0x9e3779b97f4a7c15
		value := state
		value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9
		value = (value ^ (value >> 27)) * 0x94d049bb133111eb
		values[i] = value ^ (value >> 31)
	}
	return values
}()
