package alertpolicy

import (
	"fmt"
	"strings"
)

type State string

const (
	Matched          State = "matched"
	NoMatch          State = "no_match"
	InsufficientData State = "insufficient_data"
)

type Rule struct {
	Op       string `json:"op"`
	Field    string `json:"field,omitempty"`
	Value    string `json:"value,omitempty"`
	Children []Rule `json:"children,omitempty"`
}

type Definition struct {
	Scope string `json:"scope"`
	Rule  Rule   `json:"rule"`
}

type Field struct {
	Values    []string
	Locations []Evidence
	Complete  bool
}

type Record struct {
	Path   string
	Name   string
	Fields map[string]Field
}

type Dataset struct {
	Task               Record
	Components         []Record
	ComponentsComplete bool
}

type Evidence struct {
	Path  string `json:"path,omitempty"`
	Name  string `json:"name,omitempty"`
	Field string `json:"field,omitempty"`
	Value string `json:"value,omitempty"`
}

type Evaluation struct {
	State     State      `json:"state"`
	Evidence  []Evidence `json:"evidence"`
	MatchRows int        `json:"matchRows"`
}

const MaxEvidence = 40

var fields = map[string]bool{
	"component.name": true, "component.version": true, "component.purl": true, "component.path": true,
	"license.id": true, "vulnerability.id": true, "vulnerability.cwe": true, "vulnerability.severity": true,
}

var severity = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

func Validate(definition Definition) error {
	if definition.Scope != "task" && definition.Scope != "component" {
		return fmt.Errorf("scope must be task or component")
	}
	nodes := 0
	return validateRule(definition.Rule, 1, &nodes)
}

func validateRule(rule Rule, depth int, nodes *int) error {
	*nodes = *nodes + 1
	if depth > 8 || *nodes > 64 {
		return fmt.Errorf("rule exceeds the maximum depth (8) or node count (64)")
	}
	switch rule.Op {
	case "all", "any", "not":
		if rule.Field != "" || rule.Value != "" || len(rule.Children) == 0 || (rule.Op == "not" && len(rule.Children) != 1) {
			return fmt.Errorf("invalid operands for %s", rule.Op)
		}
		for _, child := range rule.Children {
			if err := validateRule(child, depth+1, nodes); err != nil {
				return err
			}
		}
	case "eq", "contains", "atLeast", "exists":
		if !fields[rule.Field] || len(rule.Children) != 0 {
			return fmt.Errorf("invalid field or extra operands for %s", rule.Op)
		}
		if rule.Op == "exists" {
			if rule.Value != "" {
				return fmt.Errorf("exists accepts a field only")
			}
			return nil
		}
		if strings.TrimSpace(rule.Value) == "" || len(rule.Value) > 255 {
			return fmt.Errorf("rule value must contain 1–255 bytes")
		}
		if rule.Op == "atLeast" && (rule.Field != "vulnerability.severity" || severity[strings.ToLower(rule.Value)] == 0) {
			return fmt.Errorf("atLeast requires a valid vulnerability severity")
		}
	default:
		return fmt.Errorf("unknown rule operator")
	}
	return nil
}

func Evaluate(definition Definition, data Dataset) Evaluation {
	result := Evaluation{State: NoMatch, Evidence: make([]Evidence, 0)}
	if definition.Scope == "task" {
		state, evidence := evaluateRule(definition.Rule, data.Task)
		result.State = state
		if state == Matched {
			result.MatchRows = 1
			result.Evidence = evidence
		}
		return result
	}
	unknown := !data.ComponentsComplete
	for _, record := range data.Components {
		state, evidence := evaluateRule(definition.Rule, record)
		switch state {
		case InsufficientData:
			unknown = true
		case Matched:
			result.State = Matched
			result.MatchRows++
			result.Evidence = appendEvidence(result.Evidence, evidence)
		}
	}
	if result.State == NoMatch && unknown {
		result.State = InsufficientData
	}
	return result
}

func evaluateRule(rule Rule, record Record) (State, []Evidence) {
	switch rule.Op {
	case "not":
		state, _ := evaluateRule(rule.Children[0], record)
		switch state {
		case Matched:
			return NoMatch, nil
		case NoMatch:
			return Matched, []Evidence{{Path: record.Path, Name: record.Name}}
		default:
			return InsufficientData, nil
		}
	case "all", "any":
		unknown := false
		matches := make([]Evidence, 0)
		for _, child := range rule.Children {
			state, evidence := evaluateRule(child, record)
			if rule.Op == "all" && state == NoMatch || rule.Op == "any" && state == Matched {
				return state, evidence
			}
			unknown = unknown || state == InsufficientData
			matches = appendEvidence(matches, evidence)
		}
		if unknown {
			return InsufficientData, nil
		}
		if rule.Op == "all" {
			return Matched, matches
		}
		return NoMatch, nil
	}
	field := record.Fields[rule.Field]
	for index, value := range field.Values {
		if compare(rule, value) {
			if index < len(field.Locations) {
				location := field.Locations[index]
				location.Field, location.Value = rule.Field, value
				return Matched, []Evidence{location}
			}
			return Matched, []Evidence{{Path: record.Path, Name: record.Name, Field: rule.Field, Value: value}}
		}
	}
	if !field.Complete {
		return InsufficientData, nil
	}
	return NoMatch, nil
}

func compare(rule Rule, value string) bool {
	if strings.TrimSpace(value) == "" {
		return false
	}
	switch rule.Op {
	case "exists":
		return true
	case "eq":
		return strings.EqualFold(value, rule.Value)
	case "contains":
		return strings.Contains(strings.ToLower(value), strings.ToLower(rule.Value))
	case "atLeast":
		return severity[strings.ToLower(value)] >= severity[strings.ToLower(rule.Value)]
	default:
		return false
	}
}

func appendEvidence(destination, source []Evidence) []Evidence {
	return append(destination, source[:min(len(source), MaxEvidence-len(destination))]...)
}
