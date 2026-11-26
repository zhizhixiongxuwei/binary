package scanner

import (
	"regexp"
	"slices"
	"strings"

	"binaryscan.local/backend/internal/storage"
)

type nativeCheckerCoverage struct {
	AnalysisScope         string   `json:"analysisScope"`
	ProfileStatus         string   `json:"profileStatus"`
	ProfileFunctions      int      `json:"profileFunctions"`
	LinkedSourceFiles     int      `json:"linkedSourceFiles"`
	ProfileDiagnostics    []string `json:"profileDiagnostics,omitempty"`
	UnevaluatedBehavior   []string `json:"unevaluatedBehavior"`
	LockOrderRuleSelected bool     `json:"lockOrderRuleSelected"`
	LockOrderCandidates   int      `json:"lockOrderCandidates"`
}

const nativeLockOrderRule = "cwe-833-global-mutex-lock-order"

var nativeGlobalLock = regexp.MustCompile(`^DAT_[0-9a-fA-F]{4,16}$`)

type checkerLockOrder struct {
	API         string `json:"api"`
	First       string `json:"first"`
	Second      string `json:"second"`
	Path        string `json:"path"`
	FirstLine   int    `json:"firstLine"`
	FirstColumn int    `json:"firstColumn"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
}

// The profile corroborates source function identity. A complete profile does
// not make local checks a runtime memory, scheduler, or type-system analysis.
func nativeCheckerEvidence(projectRoot string, manifest storage.Manifest) (nativeCheckerCoverage, map[string]string) {
	coverage := nativeCheckerCoverage{
		AnalysisScope: "local_pseudo_c", ProfileStatus: "unavailable",
		UnevaluatedBehavior: []string{"runtime_invalid_page_fault", "general_lock_cycles_and_thread_scheduling", "dynamic_type_confusion"},
	}
	profile, err := storage.ReadNativeProfile(projectRoot, manifest)
	if err != nil {
		coverage.ProfileStatus = "invalid"
		coverage.ProfileDiagnostics = []string{"native profile did not pass integrity or format validation"}
		return coverage, nil
	}
	if profile == nil {
		return coverage, nil
	}
	coverage.ProfileStatus = "complete"
	if profile.Partial {
		coverage.ProfileStatus = "partial"
	}
	coverage.ProfileFunctions = len(profile.Functions)
	coverage.ProfileDiagnostics = profile.Diagnostics
	byFilenameEntry := make(map[string]string, len(profile.Functions))
	for _, function := range profile.Functions {
		// Keep the same filename escaping as ExportPseudoC.java. Collisions
		// across address spaces are ambiguous and must not label a finding.
		entry := strings.Map(func(character rune) rune {
			if character >= '0' && character <= '9' || character >= 'A' && character <= 'Z' ||
				character >= 'a' && character <= 'z' || character == '_' || character == '-' {
				return character
			}
			return '_'
		}, function.Entry)
		if _, exists := byFilenameEntry[entry]; exists {
			byFilenameEntry[entry] = ""
		} else {
			byFilenameEntry[entry] = function.Entry
		}
	}
	entries := make(map[string]string, len(manifest.Files))
	for _, source := range manifest.Files {
		name, found := strings.CutSuffix(source.Path, ".c")
		ordinal, encodedEntry, generated := strings.Cut(name, "_")
		if source.Language != "c" || !found || !generated || len(ordinal) != 5 ||
			strings.IndexFunc(ordinal, func(character rune) bool { return character < '0' || character > '9' }) >= 0 {
			continue
		}
		if entry := byFilenameEntry[encodedEntry]; entry != "" {
			entries[source.Path] = entry
		}
	}
	coverage.LinkedSourceFiles = len(entries)
	return coverage, entries
}

func nativeLockFindings(responses []checkerResponse, sources map[string]checkerSourceEvidence, entries map[string]string, limit int) ([]checkerFinding, bool, bool) {
	type edge struct{ api, from, to string }
	observed := make(map[edge]checkerLockOrder)
	reported := make(map[edge]bool)
	var findings []checkerFinding
	var applied, limited bool
	for _, response := range responses {
		if !slices.Contains(response.AppliedRuleIDs, nativeLockOrderRule) {
			continue
		}
		applied = true
		for _, order := range response.LockOrders {
			if entries[order.Path] == "" || !validLockOrder(order, sources[order.Path]) {
				continue
			}
			direction := edge{order.API, strings.ToUpper(order.First), strings.ToUpper(order.Second)}
			reverse := edge{direction.api, direction.to, direction.from}
			if previous, found := observed[reverse]; found && entries[previous.Path] != entries[order.Path] && !reported[direction] {
				if len(findings) >= min(limit, 256) {
					limited = true
				} else {
					findings = append(findings, checkerFinding{
						RuleID: nativeLockOrderRule, Severity: "medium", CWE: "CWE-833", Path: order.Path,
						Line: order.Line, Column: order.Column, Title: "Potential inversion of global mutex acquisition order",
						Message:  "Use the same acquisition order across both functions and review whether they can execute concurrently.",
						Evidence: map[string]any{"analysisScope": "two_function_paired_lock_orders", "acquisitionSites": []checkerLockOrder{previous, order}},
					})
					reported[direction], reported[reverse] = true, true
				}
			}
			if _, exists := observed[direction]; !exists {
				if len(observed) >= 8192 {
					limited = true
				} else {
					observed[direction] = order
				}
			}
		}
	}
	return findings, applied, limited
}

func validLockOrder(order checkerLockOrder, source checkerSourceEvidence) bool {
	if order.FirstLine <= 0 || order.FirstLine > order.Line || order.Line > len(source.lines) ||
		(order.FirstLine == order.Line && order.FirstColumn >= order.Column) || !nativeGlobalLock.MatchString(order.First) ||
		!nativeGlobalLock.MatchString(order.Second) || strings.EqualFold(order.First, order.Second) {
		return false
	}
	var api string
	switch order.API {
	case "c11":
		api = "mtx_lock"
	case "pthread":
		api = "pthread_mutex_lock"
	default:
		return false
	}
	return lockSiteMatches(source.lines[order.FirstLine-1], order.FirstColumn, api, order.First) &&
		lockSiteMatches(source.lines[order.Line-1], order.Column, api, order.Second)
}

func lockSiteMatches(line string, column int, api, global string) bool {
	if column < 1 {
		return false
	}
	units := 1
	for offset, character := range line {
		if units == column {
			statement, _, _ := strings.Cut(line[offset:], ";")
			remainder, startOK := strings.CutPrefix(statement, api)
			_, reference, addressOK := strings.Cut(remainder, "&")
			tail, nameOK := strings.CutPrefix(strings.TrimSpace(reference), global)
			return startOK && addressOK && nameOK && strings.HasPrefix(strings.TrimSpace(remainder), "(") &&
				strings.HasPrefix(strings.TrimSpace(tail), ")")
		}
		units++
		if character > 0xffff {
			units++
		}
		if units > column {
			break
		}
	}
	return false
}
