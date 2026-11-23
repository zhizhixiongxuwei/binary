package app

import (
	"encoding/json"
	"sort"
	"strings"

	"binaryscan.local/backend/internal/checkrules"
	"github.com/gin-gonic/gin"
)

type sourceSectionDefinition struct {
	category, title string
}

var sourceSectionDefinitions = []sourceSectionDefinition{
	{checkrules.CodeDefect, "普通二进制代码缺陷报告"},
	{checkrules.MaliciousCode, "恶意代码报告"},
	{checkrules.SensitiveInformation, "敏感信息报告"},
	{checkrules.ConfigurationSecurity, "配置安全报告"},
}

func (s *taskService) sourceConfigurationCoverage(ctx *gin.Context, taskID string, runIDs []string) (map[string]any, error) {
	args := []any{taskID}
	for _, id := range runIDs {
		args = append(args, id)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT run_id, JSON_EXTRACT(metadata, '$.configurationCoverage')
		FROM run_artifacts WHERE task_id=? AND run_id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(runIDs)), ",")+`)
		AND artifact_kind='checker-response-json' AND state='ready' AND deleted_at IS NULL`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]any)
	for rows.Next() {
		var id string
		var data []byte
		if err := rows.Scan(&id, &data); err != nil {
			return nil, err
		}
		var value map[string]any
		if len(data) > 0 && json.Unmarshal(data, &value) == nil && value != nil {
			result[id] = value
		}
	}
	return result, rows.Err()
}

func sourceReportSections(runs, findings []map[string]any, coverage map[string]any) []map[string]any {
	selections := make(map[string]*checkrules.Selection)
	for _, run := range runs {
		if reportText(run["kind"]) != "c_check" && reportText(run["kind"]) != "java_check" {
			continue
		}
		selection, ok := run["selection"].(*checkrules.Selection)
		if ok && selection != nil && len(selection.Categories) != 0 {
			selections[reportText(run["id"])] = selection
		}
	}
	if len(selections) == 0 {
		return nil
	}
	sections := make([]map[string]any, 0, len(sourceSectionDefinitions))
	for _, def := range sourceSectionDefinitions {
		indexes := []int{}
		severityCounts := map[string]int{}
		findingCounts := map[string]int{}
		for index, finding := range findings {
			selection := selections[reportText(finding["runId"])]
			if selection != nil && selection.Categories[reportText(finding["ruleId"])] == def.category {
				finding["category"] = def.category
				indexes = append(indexes, index)
				severityCounts[reportSeverity(finding["severity"])]++
				findingCounts[reportText(finding["runId"])]++
			}
		}
		details := []map[string]any{}
		for _, run := range runs {
			id := reportText(run["id"])
			selection := selections[id]
			if selection == nil {
				continue
			}
			ids := []string{}
			for rule, category := range selection.Categories {
				if category == def.category {
					ids = append(ids, rule)
				}
			}
			sort.Strings(ids)
			detail := map[string]any{"runId": id, "ruleIds": ids, "findingCount": findingCounts[id], "runStatus": run["status"], "resultQuality": run["resultQuality"]}
			if def.category == checkrules.ConfigurationSecurity && coverage[id] != nil {
				detail["configurationCoverage"] = coverage[id]
			}
			details = append(details, detail)
		}
		sections = append(sections, map[string]any{
			"category": def.category, "title": def.title, "findingCount": len(indexes),
			"findingIndexes": indexes, "severityCounts": severityCounts, "runCoverage": details,
		})
	}
	return sections
}

func reportOtherFindings(snapshot map[string]any) []map[string]any {
	findings := reportMapSlice(snapshot["findings"])
	if len(reportMapSlice(snapshot["sections"])) == 0 {
		return findings
	}
	other := make([]map[string]any, 0)
	for _, finding := range findings {
		if reportText(finding["category"]) == "" {
			other = append(other, finding)
		}
	}
	return other
}

func reportSectionFindings(snapshot, section map[string]any) []map[string]any {
	var selected []map[string]any
	for _, finding := range reportMapSlice(snapshot["findings"]) {
		if reportText(finding["category"]) == reportText(section["category"]) {
			selected = append(selected, finding)
		}
	}
	return selected
}

func reportSectionCoverageText(section map[string]any) []string {
	statuses := map[string]string{
		"checked":            "已检查适用配置项",
		"no_input":           "无配置输入",
		"no_applicable_keys": "文件已读取，无适用配置项",
		"partial":            "配置检查部分完成",
		"unavailable":        "配置输入已不可用",
		"unreadable":         "文件不可读、缺失或超过输入限制",
		"parse_error":        "文件解析失败",
	}
	var notes []string
	for _, detail := range reportMapSlice(section["runCoverage"]) {
		id := reportText(detail["runId"])
		ids, _ := detail["ruleIds"].([]string)
		status := reportText(detail["runStatus"])
		runLabel := id + " · " + status
		if status == "complete" {
			runLabel = id + " · 已执行"
			if reportText(detail["resultQuality"]) == "partial_source" {
				runLabel = id + " · 本次运行部分完成"
			}
		}
		if len(ids) > 0 {
			runLabel += " · " + strings.Join(ids, ", ")
		}
		notes = append(notes, runLabel)
		if reportText(section["category"]) != checkrules.ConfigurationSecurity {
			continue
		}
		config := reportMap(detail["configurationCoverage"])
		if len(config) == 0 {
			notes = append(notes, "配置检查未执行或覆盖信息不可用")
			continue
		}
		configStatus := reportText(config["status"])
		if configStatus == "checked" && reportText(detail["findingCount"]) == "0" {
			notes = append(notes, "已检查，未发现配置安全问题")
		} else {
			notes = append(notes, statuses[configStatus])
		}
		for _, file := range reportMapSlice(config["files"]) {
			notes = append(notes, reportText(file["path"])+" · "+statuses[reportText(file["status"])])
		}
		if omitted := reportText(config["omitted"]); omitted != "" && omitted != "0" {
			notes = append(notes, "受输入限制略过 "+omitted+" 个配置文件")
		}
	}
	return notes
}
