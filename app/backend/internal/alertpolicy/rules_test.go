package alertpolicy

import "testing"

func TestComponentPolicyKeepsEvidenceOnSameMember(t *testing.T) {
	policy := Definition{Scope: "component", Rule: Rule{Op: "all", Children: []Rule{
		{Op: "eq", Field: "component.name", Value: "abc"},
		{Op: "atLeast", Field: "vulnerability.severity", Value: "high"},
		{Op: "eq", Field: "license.id", Value: "MIT"},
	}}}
	if err := Validate(policy); err != nil {
		t.Fatal(err)
	}
	item := func(name, level string) Record {
		return Record{Path: name + ".jar", Name: name, Fields: map[string]Field{
			"component.name":         {Values: []string{name}, Complete: true},
			"vulnerability.severity": {Values: []string{level}, Complete: true},
			"license.id":             {Values: []string{"MIT"}, Complete: true},
		}}
	}
	data := Dataset{ComponentsComplete: true, Components: []Record{item("abc", "medium"), item("def", "critical")}}
	if got := Evaluate(policy, data); got.State != NoMatch {
		t.Fatalf("unrelated component evidence combined: %+v", got)
	}
	data.Components = append(data.Components, item("abc", "critical"))
	if got := Evaluate(policy, data); got.State != Matched || len(got.Evidence) != 3 || got.Evidence[1].Path != "abc.jar" {
		t.Fatalf("missing joined evidence: %+v", got)
	}
}

func TestUnknownDoesNotTurnIntoNegativeMatch(t *testing.T) {
	policy := Definition{Scope: "task", Rule: Rule{Op: "not", Children: []Rule{{Op: "eq", Field: "license.id", Value: "MIT"}}}}
	if got := Evaluate(policy, Dataset{}); got.State != InsufficientData {
		t.Fatalf("unknown data became a positive result: %+v", got)
	}
	data := Dataset{Task: Record{Fields: map[string]Field{"license.id": {Values: []string{"Apache-2.0"}, Complete: true}}}}
	if got := Evaluate(policy, data); got.State != Matched {
		t.Fatalf("known negative condition: %+v", got)
	}
}
