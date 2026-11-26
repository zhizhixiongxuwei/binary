package comparison

import (
	"context"
	"errors"
	"sort"
	"strings"

	"binaryscan.local/backend/internal/storage"
)

const (
	CodeVersion         = "instruction-trigrams-v1"
	MaxCodeImportBytes  = 2 << 20
	MaxCodeFunctions    = 1024
	maxCodeInstructions = 100000
	minCodeInstructions = 3
)

var (
	ErrCodeTooShort     = errors.New("comparison requires at least three instructions per side")
	ErrCodeArchitecture = errors.New("the inputs declare different instruction architectures")
)

type CodeProfile struct {
	Tool         string
	Architecture string
	Partial      bool
	Functions    []CodeFunction
}

type CodeFunction struct {
	Name         string
	Entry        string
	Instructions []string
	BlockCount   int
	Partial      bool
}

type CodeInput struct {
	Tool             string `json:"tool"`
	Architecture     string `json:"architecture,omitempty"`
	FunctionCount    int    `json:"functionCount"`
	InstructionCount int    `json:"instructionCount"`
	Partial          bool   `json:"partial"`
}

type CodeMatch struct {
	SourceName     string  `json:"sourceName"`
	SourceEntry    string  `json:"sourceEntry,omitempty"`
	TargetName     string  `json:"targetName"`
	TargetEntry    string  `json:"targetEntry,omitempty"`
	MatchedWindows int     `json:"matchedWindows"`
	SourceCoverage float64 `json:"sourceCoverage"`
	TargetCoverage float64 `json:"targetCoverage"`
	SourceBlocks   int     `json:"sourceBlocks,omitempty"`
	TargetBlocks   int     `json:"targetBlocks,omitempty"`
}

type CodeResult struct {
	Version        string      `json:"version"`
	Source         CodeInput   `json:"source"`
	Target         CodeInput   `json:"target"`
	MatchedWindows int         `json:"matchedWindows"`
	SourceCoverage float64     `json:"sourceCoverage"`
	TargetCoverage float64     `json:"targetCoverage"`
	Limited        bool        `json:"limited"`
	Matches        []CodeMatch `json:"matches"`
}

// FromNativeProfile adapts both the server's Ghidra sidecar and exported tool
// profiles to one instruction representation. Large profiles are marked partial.
func FromNativeProfile(native *storage.NativeProfile, tool, entry string) (CodeProfile, error) {
	profile := CodeProfile{Tool: tool, Architecture: normalizeArchitecture(native.LanguageID), Partial: native.Partial}
	remaining := maxCodeInstructions
	for _, function := range native.Functions {
		if entry != "" && !strings.EqualFold(entry, function.Entry) {
			continue
		}
		if len(profile.Functions) >= MaxCodeFunctions || remaining == 0 {
			profile.Partial = true
			break
		}
		item := CodeFunction{Name: function.Name, Entry: function.Entry, Partial: function.Partial, BlockCount: len(function.Blocks)}
		for _, block := range function.Blocks {
			for _, instruction := range block.Instructions {
				if remaining == 0 {
					item.Partial = true
					break
				}
				mnemonic := normalizeMnemonic(instruction.Mnemonic)
				if mnemonic != "" {
					item.Instructions = append(item.Instructions, mnemonic)
					remaining--
				}
			}
		}
		profile.Partial = profile.Partial || item.Partial
		profile.Functions = append(profile.Functions, item)
	}
	if len(profile.Functions) == 0 {
		return CodeProfile{}, ErrCodeTooShort
	}
	return profile, nil
}

type instructionWindow [3]string

type functionWindows struct {
	function CodeFunction
	windows  map[instructionWindow]int
	count    int
}

func CompareCode(ctx context.Context, source, target CodeProfile) (CodeResult, error) {
	if source.Architecture != "" && target.Architecture != "" && source.Architecture != target.Architecture {
		return CodeResult{}, ErrCodeArchitecture
	}
	left, leftTotals, leftInput, leftCount := indexCode(source)
	right, rightTotals, rightInput, rightCount := indexCode(target)
	if leftCount == 0 || rightCount == 0 {
		return CodeResult{}, ErrCodeTooShort
	}
	matched := overlapWindows(leftTotals, rightTotals)
	result := CodeResult{
		Version: CodeVersion, Source: leftInput, Target: rightInput, MatchedWindows: matched,
		SourceCoverage: float64(matched) / float64(leftCount), TargetCoverage: float64(matched) / float64(rightCount),
		Limited: leftInput.Partial || rightInput.Partial || source.Architecture == "" || target.Architecture == "" ||
			leftCount < 12 || rightCount < 12,
		Matches: make([]CodeMatch, 0),
	}
	// Each rare or moderately frequent sequence nominates candidate functions.
	// Common sequences still count in global coverage, with bounded evidence.
	targetIndex := make(map[instructionWindow][]int)
	for i, function := range right {
		for window := range function.windows {
			references := targetIndex[window]
			if len(references) < 64 {
				targetIndex[window] = append(references, i)
			}
		}
	}
	for _, function := range left {
		if err := ctx.Err(); err != nil {
			return CodeResult{}, err
		}
		if match, found := matchFunction(function, right, targetIndex); found {
			result.Matches = append(result.Matches, match)
		}
	}
	sort.SliceStable(result.Matches, func(i, j int) bool {
		return result.Matches[i].MatchedWindows > result.Matches[j].MatchedWindows
	})
	if len(result.Matches) > maxEvidence {
		result.Matches = result.Matches[:maxEvidence]
	}
	return result, nil
}

func indexCode(profile CodeProfile) ([]functionWindows, map[instructionWindow]int, CodeInput, int) {
	index := make([]functionWindows, 0, len(profile.Functions))
	totals := make(map[instructionWindow]int)
	input := CodeInput{Tool: profile.Tool, Architecture: profile.Architecture, Partial: profile.Partial}
	count := 0
	for _, item := range profile.Functions {
		input.InstructionCount += len(item.Instructions)
		if len(item.Instructions) < minCodeInstructions {
			continue
		}
		windows := make(map[instructionWindow]int)
		for i := 2; i < len(item.Instructions); i++ {
			window := instructionWindow{item.Instructions[i-2], item.Instructions[i-1], item.Instructions[i]}
			totals[window]++
			windows[window]++
		}
		windowCount := len(item.Instructions) - 2
		count += windowCount
		index = append(index, functionWindows{function: item, windows: windows, count: windowCount})
	}
	input.FunctionCount = len(index)
	return index, totals, input, count
}

func overlapWindows(left, right map[instructionWindow]int) int {
	if len(left) > len(right) {
		left, right = right, left
	}
	total := 0
	for window, count := range left {
		total += min(count, right[window])
	}
	return total
}

func matchFunction(source functionWindows, targets []functionWindows, index map[instructionWindow][]int) (CodeMatch, bool) {
	votes := make(map[int]int)
	for window := range source.windows {
		for _, target := range index[window] {
			votes[target]++
		}
	}
	candidates := make([]int, 0, len(votes))
	for id := range votes {
		candidates = append(candidates, id)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if votes[candidates[i]] == votes[candidates[j]] {
			return candidates[i] < candidates[j]
		}
		return votes[candidates[i]] > votes[candidates[j]]
	})
	best := CodeMatch{}
	for _, candidate := range candidates[:min(len(candidates), 16)] {
		target := targets[candidate]
		count := overlapWindows(source.windows, target.windows)
		if count <= best.MatchedWindows {
			continue
		}
		best = CodeMatch{
			SourceName: source.function.Name, SourceEntry: source.function.Entry,
			TargetName: target.function.Name, TargetEntry: target.function.Entry,
			MatchedWindows: count, SourceCoverage: float64(count) / float64(source.count),
			TargetCoverage: float64(count) / float64(target.count), SourceBlocks: source.function.BlockCount,
			TargetBlocks: target.function.BlockCount,
		}
	}
	return best, best.MatchedWindows > 0
}

func normalizeArchitecture(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch {
	case value == "x86_64" || value == "amd64" || value == "x64" || strings.HasPrefix(value, "x86:le:64"):
		return "x86-64"
	case value == "x86" || value == "i386" || strings.HasPrefix(value, "x86:le:32"):
		return "x86-32"
	case value == "aarch64" || value == "arm64" || strings.HasPrefix(value, "aarch64:"):
		return "arm-64"
	case value == "arm" || value == "arm32" || strings.HasPrefix(value, "arm:"):
		return "arm-32"
	default:
		return value
	}
}

func normalizeMnemonic(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "jz", "je":
		return "je"
	case "jnz", "jne":
		return "jne"
	case "sal":
		return "shl"
	case "retn", "retq", "retl":
		return "ret"
	case "callq", "calll":
		return "call"
	default:
		if !mnemonicPattern.MatchString(value) {
			return ""
		}
		return value
	}
}
