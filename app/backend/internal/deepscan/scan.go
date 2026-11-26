package deepscan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"binaryscan.local/backend/internal/extract"
	"binaryscan.local/backend/internal/filetype"
	"binaryscan.local/backend/internal/storage"
)

const Version = "deep-scan-v1"

type Vulnerability struct {
	ID           string `json:"id"`
	Severity     string `json:"severity"`
	FixedVersion string `json:"fixedVersion,omitempty"`
	Title        string `json:"title,omitempty"`
}

type Component struct {
	Path                    string          `json:"path"`
	Name                    string          `json:"name"`
	Version                 string          `json:"version,omitempty"`
	PURL                    string          `json:"purl,omitempty"`
	Evidence                string          `json:"evidence"`
	Licenses                []string        `json:"licenses"`
	LicenseEvidence         []string        `json:"licenseEvidence,omitempty"`
	LicensesComplete        bool            `json:"licensesComplete"`
	Vulnerabilities         []Vulnerability `json:"vulnerabilities"`
	VulnerabilitiesComplete bool            `json:"vulnerabilitiesComplete"`
}

type Member struct {
	Path                string                `json:"path"`
	Format              string                `json:"format"`
	SizeBytes           int64                 `json:"sizeBytes"`
	SHA256              string                `json:"sha256,omitempty"`
	Status              string                `json:"status"`
	Reason              string                `json:"reason,omitempty"`
	Dependencies        []string              `json:"dependencies,omitempty"`
	DependenciesPartial bool                  `json:"dependenciesPartial,omitempty"`
	Exports             []string              `json:"exports,omitempty"`
	NativeType          string                `json:"nativeType,omitempty"`
	Soname              string                `json:"soname,omitempty"`
	Managed             bool                  `json:"managed,omitempty"`
	CLRAssembly         *CLRAssemblyIdentity  `json:"clrAssembly,omitempty"`
	CLRAssemblyRefs     []CLRAssemblyIdentity `json:"clrAssemblyRefs,omitempty"`
	CLRMetadataPartial  bool                  `json:"clrMetadataPartial,omitempty"`
}

type Result struct {
	Version            string      `json:"version"`
	Partial            bool        `json:"partial"`
	ComponentsComplete bool        `json:"componentsComplete"`
	ExpandedBytes      int64       `json:"expandedBytes"`
	Members            []Member    `json:"members"`
	Components         []Component `json:"components"`
	Diagnostics        []string    `json:"diagnostics"`
}

func Supports(format string) bool {
	if isNative(format) {
		return true
	}
	_, supported := filetype.ArchiveFormat(format)
	return supported
}

func isNative(format string) bool {
	switch format {
	case "pe", "pe32", "pe32+", "elf", "elf32", "elf64":
		return true
	default:
		return false
	}
}

type Limits struct {
	Bytes int64
	Files int
	Depth int
}

type scan struct {
	ctx    context.Context
	work   string
	limits Limits
	result *Result
}

var errBudget = errors.New("deep scan expansion limit reached")

func Scan(ctx context.Context, filename, logicalPath, format, work string, limits Limits) (Result, error) {
	if limits.Bytes <= 0 || limits.Files < 1 || limits.Depth < 1 || !Supports(format) {
		return Result{}, errors.New("invalid deep scan input or limits")
	}
	result := Result{Version: Version, ComponentsComplete: true, Members: []Member{}, Components: []Component{}, Diagnostics: []string{}}
	info, err := os.Stat(filename)
	if err != nil {
		return Result{}, err
	}
	state := scan{ctx: ctx, work: work, limits: limits, result: &result}
	root := Member{Path: logicalPath, Format: format, SizeBytes: info.Size(), Status: "scanned"}
	state.result.Members = append(state.result.Members, root)
	state.inspect(filename, format, 0, 0)
	return result, ctx.Err()
}

func (s *scan) inspect(filename, format string, memberIndex, depth int) {
	member := s.result.Members[memberIndex]
	if isNative(format) {
		components, err := scanNative(filename, &member)
		s.result.Members[memberIndex] = member
		s.addComponents(components)
		if err != nil {
			s.markPartial(memberIndex, "native_metadata_unavailable")
		} else if member.CLRMetadataPartial {
			s.markPartial(memberIndex, "clr_metadata_incomplete")
		} else if member.DependenciesPartial {
			s.markPartial(memberIndex, "native_metadata_limit")
		}
		if len(components) == 0 {
			s.result.ComponentsComplete = false
		}
		return
	}
	if format == "jar" || format == "war" || format == "ear" {
		components, err := scanJVM(filename, member.Path)
		s.addComponents(components)
		if err != nil {
			s.markPartial(memberIndex, "jvm_metadata_incomplete")
		}
		if len(components) == 0 {
			s.result.ComponentsComplete = false
		}
	}
	archiveFormat, archive := filetype.ArchiveFormat(format)
	if !archive {
		switch format {
		case "zpaq", "ubifs":
			s.markPartial(memberIndex, "format_contents_not_available")
		case "unknown":
			s.result.Members[memberIndex].Status = "listed"
		}
		return
	}
	if depth >= s.limits.Depth {
		s.markPartial(memberIndex, "nested_depth_limit")
		return
	}
	seen := make(map[string]bool)
	err := extract.Walk(s.ctx, filename, filepath.Base(member.Path), archiveFormat, s.limits.Files,
		func(entry extract.Entry, source io.Reader) error {
			if len(s.result.Members) >= s.limits.Files || s.result.ExpandedBytes >= s.limits.Bytes {
				return errBudget
			}
			if !entry.Regular || entry.Size == 0 {
				return nil
			}
			name, err := storage.CleanRelativePath(entry.Name)
			if err != nil || !utf8.ValidString(name) || strings.ContainsAny(name, "!\r\n") ||
				strings.IndexFunc(name, unicode.IsControl) >= 0 || !utf8.ValidString(member.Path) {
				return fmt.Errorf("unusable member path")
			}
			logicalPath := member.Path + "!/" + name
			if seen[name] || len(logicalPath) > 1800 {
				return fmt.Errorf("duplicate or oversized member path")
			}
			seen[name] = true
			return s.scanEntry(source, entry.Size, logicalPath, depth+1)
		})
	if err != nil {
		reason := "archive_expansion_incomplete"
		if errors.Is(err, errBudget) {
			reason = "archive_expansion_limit"
		} else if errors.Is(err, extract.ErrOTABaselineRequired) {
			reason = "ota_baseline_required"
		}
		s.markPartial(memberIndex, reason)
	}
}

func (s *scan) scanEntry(source io.Reader, expected int64, logicalPath string, depth int) error {
	remaining := s.limits.Bytes - s.result.ExpandedBytes
	if expected > remaining {
		return errBudget
	}
	file, err := os.CreateTemp(s.work, "member-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(contextReader{s.ctx, source}, remaining+1))
	closeErr := file.Close()
	if size > remaining {
		return errBudget
	}
	s.result.ExpandedBytes += size
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if expected >= 0 && size != expected {
		return errors.New("archive member size mismatch")
	}
	detected, detectErr := filetype.Detect(file.Name(), logicalPath)
	entry := Member{Path: logicalPath, Format: detected.Format, SizeBytes: size, SHA256: hex.EncodeToString(hash.Sum(nil)), Status: "scanned"}
	index := len(s.result.Members)
	s.result.Members = append(s.result.Members, entry)
	if detectErr != nil {
		s.markPartial(index, "member_format_invalid")
		return nil
	}
	s.inspect(file.Name(), detected.Format, index, depth)
	return nil
}

func (s *scan) addComponents(components []Component) {
	const maxComponents = 2000
	for _, value := range components {
		if len(s.result.Components) >= maxComponents {
			s.result.AddDiagnostic("component_limit")
			s.result.ComponentsComplete = false
			return
		}
		value.Licenses = append([]string{}, value.Licenses...)
		value.Vulnerabilities = []Vulnerability{}
		s.result.Components = append(s.result.Components, value)
	}
}

func (s *scan) markPartial(index int, reason string) {
	s.result.Members[index].Status = "partial"
	s.result.Members[index].Reason = reason
	s.result.Partial = true
	s.result.ComponentsComplete = false
}

func (r *Result) AddDiagnostic(reason string) {
	r.Partial = true
	for _, existing := range r.Diagnostics {
		if existing == reason {
			return
		}
	}
	if len(r.Diagnostics) < 64 {
		r.Diagnostics = append(r.Diagnostics, reason)
	}
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(dst []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(dst)
}
