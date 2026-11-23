package impact

type EngineComparison struct {
	Version      string         `json:"version"`
	Status       string         `json:"status"`
	Counts       map[string]int `json:"counts"`
	DurationMs   int64          `json:"durationMs"`
	PeakRSSBytes *int64         `json:"peakRssBytes,omitempty"`
	ViewDigest   string         `json:"viewDigest,omitempty"`
	Diagnostics  []string       `json:"diagnostics"`
}

type ComparisonSummary struct {
	SCARunID             string             `json:"scaRunId"`
	InventoryID          string             `json:"inventoryId"`
	EnvironmentVersionID string             `json:"environmentVersionId"`
	KnowledgeDigest      string             `json:"knowledgeDigest"`
	EngineResults        []EngineComparison `json:"engines"`
	Total                int                `json:"total"`
	Differences          int                `json:"differences"`
}

type ComparisonOccurrence struct {
	OccurrenceID     string         `json:"occurrenceId"`
	Vulnerability    string         `json:"vulnerabilityId"`
	ComponentName    string         `json:"componentName"`
	ComponentVersion string         `json:"componentVersion"`
	ComponentPath    string         `json:"componentPath"`
	Methods          []MethodTarget `json:"methods,omitempty"`
	ASM              CodeResult     `json:"asm"`
	SootUp           CodeResult     `json:"sootUp"`
}
