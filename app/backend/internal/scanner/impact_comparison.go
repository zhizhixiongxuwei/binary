package scanner

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"binaryscan.local/backend/internal/impact"
	"binaryscan.local/backend/internal/job"
	"binaryscan.local/backend/internal/sca"
)

func (e *Executor) compareImpact(ctx context.Context, claim job.Claim, request impact.RunRequest,
	javaRequest impact.JavaRequest, occurrences []sca.Occurrence, rules map[string]*impact.Rule) error {
	versions := []string{impact.ASMEngine, impact.SootUpEngine}
	responses := make([]impact.JavaResponse, len(versions))
	engines := make([]impact.EngineComparison, len(versions))
	quality := "complete"
	javaRequest.Schema = "java-impact-v2"
	for i, version := range versions {
		engine := impact.EngineComparison{Version: version, Status: "not_run", Diagnostics: []string{},
			Counts: map[string]int{"reachable": 0, "not_reachable": 0, "unknown": 0}}
		if len(javaRequest.Targets) > 0 {
			job.ReportProgress(ctx, "bytecode-reachability", int64(i), int64(len(versions)), "engines")
			javaRequest.Engine = version
			started := time.Now()
			response, err := impact.CallJava(ctx, e.cfg.Worker.JavaCheckerURL, javaRequest)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				if i == 0 && strings.Contains(err.Error(), "JAVA_IMPACT_UNAVAILABLE: 429") {
					return job.Retryable(err, 5*time.Second)
				}
				engine.Status = "failed"
				engine.DurationMs = time.Since(started).Milliseconds()
				engine.Diagnostics = append(engine.Diagnostics, err.Error())
			} else {
				responses[i] = response
				engine.Status = "complete"
				engine.DurationMs, engine.PeakRSSBytes = response.DurationMs, response.PeakRSSBytes
				engine.ViewDigest = response.ViewDigest
				engine.Diagnostics = append(engine.Diagnostics, response.Diagnostics...)
				if response.ViewDigest == "" {
					engine.Status = "failed"
				}
			}
		}
		if engine.Status == "failed" {
			quality = "partial"
		}
		engines[i] = engine
	}
	if first, second := engines[0].ViewDigest, engines[1].ViewDigest; first != "" && second != "" && first != second {
		return fmt.Errorf("IMPACT_COMPARISON_VIEW_MISMATCH")
	}

	items := make([]impact.ComparisonOccurrence, 0, len(occurrences))
	differences := 0
	for _, occurrence := range occurrences {
		rule := rules[occurrence.ID]
		results := make([]impact.CodeResult, len(versions))
		for i, version := range versions {
			result := responses[i].Results[occurrence.ID]
			if result.State == "" {
				result = impact.CodeResult{State: "unknown", EngineVersion: version, Path: []string{},
					Diagnostics: []string{"BYTECODE_OR_RULE_MAPPING_UNAVAILABLE"}}
				if rule != nil {
					result.RuleID = rule.ID
				}
				if engines[i].Status == "failed" {
					result.Diagnostics = engines[i].Diagnostics
				}
			}
			if result.State == "not_reachable" && (rule == nil || !rule.CodeCoverageComplete) {
				result.State = "unknown"
				result.Complete = false
				result.Diagnostics = append(result.Diagnostics, "RULE_TARGET_COVERAGE_NOT_COMPLETE")
			}
			if result.State == "unknown" {
				quality = "partial"
			}
			engines[i].Counts[result.State]++
			results[i] = result
		}
		if results[0].State != results[1].State {
			differences++
		}
		item := impact.ComparisonOccurrence{OccurrenceID: occurrence.ID, Vulnerability: occurrence.Vulnerability.ID,
			ComponentName: occurrence.Vulnerability.Component.Name, ComponentVersion: occurrence.Vulnerability.Component.Version,
			ComponentPath: occurrence.Vulnerability.Component.Path, ASM: results[0], SootUp: results[1]}
		if rule != nil {
			item.Methods = rule.TargetMethods
		}
		items = append(items, item)
	}
	summary := impact.ComparisonSummary{SCARunID: request.SCARunID, InventoryID: request.InventoryID,
		EnvironmentVersionID: request.EnvironmentVersionID, KnowledgeDigest: request.KnowledgeDigest,
		EngineResults: engines, Total: len(items), Differences: differences}
	return e.jobs.WithFence(ctx, claim, func(tx *sql.Tx) error {
		metadata, err := json.Marshal(summary)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO impact_comparisons (run_id,summary) VALUES (?,?)`, claim.RunID, metadata); err != nil {
			return err
		}
		for _, item := range items {
			body, err := json.Marshal(item)
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO impact_comparison_occurrences (run_id,occurrence_id,details) VALUES (?,?,?)`, claim.RunID, item.OccurrenceID, body); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE runs SET tool_name='java-impact-comparison',tool_version=?,ruleset_version=?,result_quality=? WHERE id=?`,
			impact.Version, request.KnowledgeDigest, quality, claim.RunID)
		return err
	})
}
