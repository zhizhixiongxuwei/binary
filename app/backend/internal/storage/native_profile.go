package storage

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"
)

const (
	NativeProfilePath    = "native-profile.jsonl"
	NativeProfileLimit   = 16 << 20
	nativeProfileVersion = "native-profile-v1"
	nativeProfileRowMax  = 2 << 20
)

type NativeProfile struct {
	LanguageID     string
	CompilerSpecID string
	ImageBase      string
	Functions      []NativeFunction
	Partial        bool
	Diagnostics    []string
}

type NativeFunction struct {
	Entry   string        `json:"entry"`
	Name    string        `json:"name"`
	Blocks  []NativeBlock `json:"blocks"`
	Partial bool          `json:"partial"`
}

type NativeBlock struct {
	Start        string              `json:"start"`
	Successors   []string            `json:"successors"`
	Instructions []NativeInstruction `json:"instructions"`
}

type NativeInstruction struct {
	Address  string `json:"address"`
	Mnemonic string `json:"mnemonic"`
	Length   int    `json:"length"`
}

func (w *Workspace) WriteNativeProfile(source io.Reader) error {
	body, err := io.ReadAll(io.LimitReader(source, NativeProfileLimit+1))
	if err != nil {
		return err
	}
	if _, err := ParseNativeProfile(body); err != nil {
		return err
	}
	path := filepath.Join(w.root, NativeProfilePath)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(body)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write native profile: write=%v close=%v", writeErr, closeErr)
	}
	w.nativeProfile = &ManifestSidecar{
		Path: NativeProfilePath, SHA256: fmt.Sprintf("%x", sha256.Sum256(body)), SizeBytes: int64(len(body)),
	}
	return nil
}

// ReadNativeProfile loads the optional profile pinned by a verified project manifest.
func ReadNativeProfile(root string, manifest Manifest) (*NativeProfile, error) {
	meta := manifest.NativeProfile
	if meta == nil {
		return nil, nil
	}
	if manifest.Kind != "native" || manifest.ToolName != "ghidra" || meta.Path != NativeProfilePath ||
		meta.SizeBytes <= 0 || meta.SizeBytes > NativeProfileLimit {
		return nil, fmt.Errorf("invalid native profile metadata")
	}
	path := filepath.Join(root, NativeProfilePath)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != meta.SizeBytes {
		return nil, fmt.Errorf("native profile does not match project metadata")
	}
	stream, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	body, err := io.ReadAll(io.LimitReader(stream, meta.SizeBytes+1))
	if err != nil || int64(len(body)) != meta.SizeBytes || fmt.Sprintf("%x", sha256.Sum256(body)) != meta.SHA256 {
		return nil, fmt.Errorf("native profile does not match project digest")
	}
	return ParseNativeProfile(body)
}

// ParseNativeProfile validates the native-profile-v1 JSON Lines interchange format.
func ParseNativeProfile(body []byte) (*NativeProfile, error) {
	if len(body) > NativeProfileLimit || !utf8.Valid(body) {
		return nil, fmt.Errorf("native profile exceeds size limit or contains invalid UTF-8")
	}
	rows := bufio.NewScanner(bytes.NewReader(body))
	rows.Buffer(make([]byte, 4096), nativeProfileRowMax)
	var header struct {
		Type, Version, LanguageID, CompilerSpecID, ImageBase string
	}
	if !rows.Scan() || json.Unmarshal(rows.Bytes(), &header) != nil || header.Type != "header" ||
		header.Version != nativeProfileVersion || header.LanguageID == "" || header.CompilerSpecID == "" || header.ImageBase == "" {
		return nil, fmt.Errorf("invalid native profile header")
	}
	profile := &NativeProfile{LanguageID: header.LanguageID, CompilerSpecID: header.CompilerSpecID, ImageBase: header.ImageBase}
	entries := make(map[string]bool)
	var summaryRead, functionPartial bool
	for rows.Scan() {
		var row struct {
			Type string
			NativeFunction
			FunctionCount int
			Diagnostics   []string
		}
		if summaryRead || json.Unmarshal(rows.Bytes(), &row) != nil {
			return nil, fmt.Errorf("invalid native profile row")
		}
		switch row.Type {
		case "function":
			if len(profile.Functions) >= MaxSourceFiles || entries[row.Entry] || !validNativeFunction(row.NativeFunction) {
				return nil, fmt.Errorf("invalid native profile function")
			}
			profile.Functions = append(profile.Functions, row.NativeFunction)
			entries[row.Entry] = true
			functionPartial = functionPartial || row.Partial
		case "summary":
			if row.FunctionCount != len(profile.Functions) || row.Partial != (len(row.Diagnostics) > 0) ||
				(!row.Partial && (functionPartial || row.FunctionCount == 0)) {
				return nil, fmt.Errorf("inconsistent native profile summary")
			}
			profile.Partial, profile.Diagnostics, summaryRead = row.Partial, row.Diagnostics, true
		default:
			return nil, fmt.Errorf("unknown native profile row type")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read native profile row: %w", err)
	}
	if !summaryRead {
		return nil, fmt.Errorf("native profile summary is missing")
	}
	return profile, nil
}

func validNativeFunction(function NativeFunction) bool {
	if function.Entry == "" || function.Name == "" || function.Blocks == nil || len(function.Blocks) > 512 {
		return false
	}
	instructionCount := 0
	for _, block := range function.Blocks {
		if block.Start == "" || block.Successors == nil || len(block.Successors) > 32 || block.Instructions == nil {
			return false
		}
		for _, target := range block.Successors {
			if target == "" {
				return false
			}
		}
		instructionCount += len(block.Instructions)
		if instructionCount > 4096 {
			return false
		}
		for _, instruction := range block.Instructions {
			if instruction.Address == "" || instruction.Mnemonic == "" || instruction.Length <= 0 {
				return false
			}
		}
	}
	return instructionCount != 0 || function.Partial
}
