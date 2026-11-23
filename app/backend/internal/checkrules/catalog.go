package checkrules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	CodeDefect            = "code_defect"
	MaliciousCode         = "malicious_code"
	SensitiveInformation  = "sensitive_information"
	ConfigurationSecurity = "configuration_security"
)

func validCategory(value string) bool {
	switch value {
	case CodeDefect, MaliciousCode, SensitiveInformation, ConfigurationSecurity:
		return true
	default:
		return false
	}
}

type Rule struct {
	Category       string   `json:"category,omitempty"`
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	CWEs           []string `json:"cwes"`
	Severity       string   `json:"severity"`
	Language       string   `json:"language"`
	DefaultEnabled bool     `json:"default_enabled"`
	Limitations    []string `json:"limitations"`
}
type Catalog struct {
	Version        string `json:"version"`
	Language       string `json:"language"`
	CatalogVersion string `json:"catalogVersion"`
	Rules          []Rule `json:"rules"`
}
type Observation struct {
	Language string   `json:"language"`
	Status   string   `json:"status"`
	Error    string   `json:"error"`
	Catalog  *Catalog `json:"catalog"`
}
type Selection struct {
	Categories     map[string]string `json:"categories,omitempty"`
	CatalogVersion string            `json:"catalog_version"`
	EnabledRuleIDs []string          `json:"enabled_rule_ids"`
	TotalRules     int               `json:"total_rules"`
	EnabledCount   int               `json:"enabled_count"`
	Mode           string            `json:"mode"`
	Engine         string            `json:"engine"`
	Language       string            `json:"language"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
var versionPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var ErrUnavailable = errors.New("checker rule catalog unavailable")
var ErrVersion = errors.New("checker rule catalog version mismatch")
var ErrSelection = errors.New("invalid checker rule selection")

func (c Catalog) Validate(language string) error {
	if c.Version != "checker-v1" || c.Language != language || !versionPattern.MatchString(c.CatalogVersion) || len(c.Rules) == 0 || len(c.Rules) > 1000 {
		return ErrUnavailable
	}
	seen := map[string]bool{}
	categorized := c.Rules[0].Category != ""
	for _, rule := range c.Rules {
		if !idPattern.MatchString(rule.ID) || seen[rule.ID] || rule.Language != language || strings.TrimSpace(rule.Name) == "" {
			return ErrUnavailable
		}
		if (rule.Category != "") != categorized || categorized && (language == "python" || !validCategory(rule.Category)) {
			return ErrUnavailable
		}
		seen[rule.ID] = true
	}
	return nil
}
func Normalize(ids []string) ([]string, error) {
	if len(ids) == 0 || len(ids) > 1000 {
		return nil, ErrSelection
	}
	seen := map[string]bool{}
	result := []string{}
	for _, id := range ids {
		if !idPattern.MatchString(id) {
			return nil, ErrSelection
		}
		if !seen[id] {
			seen[id] = true
			result = append(result, id)
		}
	}
	sort.Strings(result)
	return result, nil
}
func Select(c Catalog, ids []string, version string, all bool) (*Selection, error) {
	if c.Validate(c.Language) != nil {
		return nil, ErrUnavailable
	}
	if !all && version != c.CatalogVersion {
		return nil, ErrVersion
	}
	if all {
		ids = make([]string, 0, len(c.Rules))
		for _, rule := range c.Rules {
			ids = append(ids, rule.ID)
		}
	}
	normalized, err := Normalize(ids)
	if err != nil {
		return nil, err
	}
	known := make(map[string]string, len(c.Rules))
	for _, rule := range c.Rules {
		known[rule.ID] = rule.Category
	}
	var categories map[string]string
	if c.Rules[0].Category != "" {
		categories = make(map[string]string)
	}
	hasDefect := false
	for _, id := range normalized {
		category, exists := known[id]
		if !exists {
			return nil, ErrSelection
		}
		hasDefect = hasDefect || category == CodeDefect
		if categories != nil {
			categories[id] = category
		}
	}
	if categories != nil {
		if !hasDefect {
			return nil, ErrSelection
		}
		for id, category := range known {
			if _, exists := categories[id]; !exists && category != CodeDefect {
				normalized = append(normalized, id)
				categories[id] = category
			}
		}
		sort.Strings(normalized)
	}
	mode := "custom"
	if len(normalized) == len(c.Rules) {
		mode = "all"
	}
	return &Selection{Categories: categories, CatalogVersion: c.CatalogVersion, EnabledRuleIDs: normalized, EnabledCount: len(normalized), TotalRules: len(c.Rules), Mode: mode, Engine: c.Language + "-checker", Language: c.Language}, nil
}

// MatchesRequest compares selections on retry without consulting a newer catalog.
func (s Selection) MatchesRequest(ids []string) bool {
	if s.Categories == nil {
		return slices.Equal(s.EnabledRuleIDs, ids)
	}
	ordinary := make([]string, 0, len(ids))
	for _, id := range ids {
		category, exists := s.Categories[id]
		if !exists {
			return false
		}
		if category == CodeDefect {
			ordinary = append(ordinary, id)
		}
	}
	expected := make([]string, 0, len(s.EnabledRuleIDs))
	for _, id := range s.EnabledRuleIDs {
		if s.Categories[id] == CodeDefect {
			expected = append(expected, id)
		}
	}
	return slices.Equal(ordinary, expected)
}

func Same(a, b *Selection) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if !maps.Equal(a.Categories, b.Categories) || a.CatalogVersion != b.CatalogVersion || a.Language != b.Language || a.Engine != b.Engine || a.TotalRules != b.TotalRules || len(a.EnabledRuleIDs) != len(b.EnabledRuleIDs) {
		return false
	}
	for i := range a.EnabledRuleIDs {
		if a.EnabledRuleIDs[i] != b.EnabledRuleIDs[i] {
			return false
		}
	}
	return true
}
func FromRequest(body []byte) (*Selection, error) {
	var request struct {
		Selection *Selection `json:"selection"`
	}
	if len(body) == 0 || string(body) == "null" {
		return nil, nil
	}
	if json.Unmarshal(body, &request) != nil {
		return nil, ErrSelection
	}
	if request.Selection == nil {
		return nil, nil
	}
	s := request.Selection
	ids, err := Normalize(s.EnabledRuleIDs)
	if err != nil || !versionPattern.MatchString(s.CatalogVersion) || s.TotalRules < len(ids) || s.TotalRules > 1000 || s.EnabledCount != len(ids) || s.Engine != s.Language+"-checker" || (s.Language != "c" && s.Language != "java" && s.Language != "python") || (s.Mode != "all" && s.Mode != "custom") || ((s.Mode == "all") != (len(ids) == s.TotalRules)) {
		return nil, ErrSelection
	}
	if s.Categories != nil {
		if len(s.Categories) != len(ids) || s.Language == "python" {
			return nil, ErrSelection
		}
		hasDefect := false
		for _, id := range ids {
			if !validCategory(s.Categories[id]) {
				return nil, ErrSelection
			}
			hasDefect = hasDefect || s.Categories[id] == CodeDefect
		}
		if !hasDefect {
			return nil, ErrSelection
		}
	}
	s.EnabledRuleIDs = ids
	return s, nil
}
func BaseURL(url string) string { return strings.TrimSuffix(strings.TrimRight(url, "/"), "/v1/check") }
func Fetch(ctx context.Context, url, language string) (Catalog, error) {
	var result Catalog
	if url == "" {
		return result, ErrUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, BaseURL(url)+"/v1/rules", nil)
	if err != nil {
		return result, ErrUnavailable
	}
	client := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return result, ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return result, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(body) > 1<<20 {
		return result, ErrUnavailable
	}
	if json.Unmarshal(body, &result) != nil || result.Validate(language) != nil {
		return Catalog{}, ErrUnavailable
	}
	return result, nil
}
func Describe(selection *Selection) string {
	if selection == nil {
		return "规则选择未记录（历史运行）"
	}
	return fmt.Sprintf("启用 %d/%d 条规则；目录 %s；仅评价已启用规则：%s", selection.EnabledCount, selection.TotalRules, selection.CatalogVersion, strings.Join(selection.EnabledRuleIDs, ", "))
}
