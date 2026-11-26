package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"binaryscan.local/backend/internal/alertpolicy"
	"binaryscan.local/backend/internal/deepscan"
)

const maxAlertComponents = 5000

func loadAlertDataset(ctx context.Context, tx *sql.Tx, taskID string, cutoff time.Time) (alertpolicy.Dataset, error) {
	fields := make(map[string]alertpolicy.Field)
	data := alertpolicy.Dataset{Task: alertpolicy.Record{Fields: fields}, ComponentsComplete: true}
	licensesComplete, advisoriesComplete := true, true
	rows, err := tx.QueryContext(ctx, `SELECT d.result FROM deep_scan_results d
		JOIN runs r ON r.id = d.run_id
		WHERE r.task_id = ? AND r.published_at <= ?
		AND NOT EXISTS (SELECT 1 FROM deep_scan_results newer JOIN runs n ON n.id = newer.run_id
			WHERE n.task_id = r.task_id AND n.subject_id = r.subject_id AND n.published_at <= ?
			AND (n.published_at > r.published_at OR (n.published_at = r.published_at AND n.id > r.id)))
		ORDER BY r.published_at DESC, r.id DESC LIMIT 33`, taskID, cutoff, cutoff)
	if err != nil {
		return data, err
	}
	defer rows.Close()
	scanCount := 0
	for rows.Next() {
		scanCount++
		if scanCount > 32 {
			data.ComponentsComplete = false
			break
		}
		var body []byte
		if err := rows.Scan(&body); err != nil {
			return data, err
		}
		var result deepscan.Result
		if err := json.Unmarshal(body, &result); err != nil {
			return data, err
		}
		data.ComponentsComplete = data.ComponentsComplete && result.ComponentsComplete
		for _, component := range result.Components {
			if len(data.Components) == maxAlertComponents {
				data.ComponentsComplete = false
				break
			}
			record := componentAlertRecord(component)
			data.Components = append(data.Components, record)
			licensesComplete = licensesComplete && component.LicensesComplete
			advisoriesComplete = advisoriesComplete && component.VulnerabilitiesComplete
			for name, field := range record.Fields {
				addAlertValues(fields, name, record.Path, record.Name, field.Values...)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return data, err
	}
	if err := rows.Close(); err != nil {
		return data, err
	}
	data.ComponentsComplete = data.ComponentsComplete && scanCount > 0
	for _, name := range []string{"component.name", "component.path", "component.version", "component.purl", "license.id", "vulnerability.id", "vulnerability.severity"} {
		field := fields[name]
		field.Complete = data.ComponentsComplete
		switch name {
		case "component.version", "component.purl":
			// Absence of recovered version or identity is unclassified.
			for _, component := range data.Components {
				if !component.Fields[name].Complete {
					field.Complete = false
					break
				}
			}
		case "license.id":
			field.Complete = field.Complete && licensesComplete
		case "vulnerability.id", "vulnerability.severity":
			field.Complete = field.Complete && advisoriesComplete
		}
		fields[name] = field
	}
	return data, addAlertFindings(ctx, tx, taskID, cutoff, fields)
}

func componentAlertRecord(component deepscan.Component) alertpolicy.Record {
	fields := map[string]alertpolicy.Field{
		"component.name":    {Values: []string{component.Name}, Complete: component.Name != ""},
		"component.version": {Values: []string{component.Version}, Complete: component.Version != ""},
		"component.purl":    {Values: []string{component.PURL}, Complete: component.PURL != ""},
		"component.path":    {Values: []string{component.Path}, Complete: component.Path != ""},
		"license.id":        {Values: component.Licenses, Complete: component.LicensesComplete},
	}
	ids, severities := make([]string, 0, len(component.Vulnerabilities)), make([]string, 0, len(component.Vulnerabilities))
	for _, finding := range component.Vulnerabilities {
		ids = append(ids, finding.ID)
		severities = append(severities, finding.Severity)
	}
	fields["vulnerability.id"] = alertpolicy.Field{Values: ids, Complete: component.VulnerabilitiesComplete}
	fields["vulnerability.severity"] = alertpolicy.Field{Values: severities, Complete: component.VulnerabilitiesComplete}
	return alertpolicy.Record{Path: component.Path, Name: component.Name, Fields: fields}
}

func addAlertValues(fields map[string]alertpolicy.Field, key, path, name string, values ...string) {
	field := fields[key]
	for _, value := range values {
		if value != "" {
			field.Values = append(field.Values, value)
			field.Locations = append(field.Locations, alertpolicy.Evidence{Path: path, Name: name})
		}
	}
	fields[key] = field
}

func addAlertFindings(ctx context.Context, tx *sql.Tx, taskID string, cutoff time.Time, fields map[string]alertpolicy.Field) error {
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(f.external_id, ''), COALESCE(f.cwe, ''),
		f.severity, COALESCE(f.logical_path, '')
		FROM findings f JOIN runs r ON r.id = f.run_id
		WHERE f.task_id = ? AND r.published_at <= ?
		AND NOT EXISTS (SELECT 1 FROM runs n
			WHERE n.task_id = r.task_id AND n.kind = r.kind AND n.subject_id = r.subject_id
			AND n.published_at <= ?
			AND (n.published_at > r.published_at OR (n.published_at = r.published_at AND n.id > r.id)))
		ORDER BY f.id LIMIT 10001`, taskID, cutoff, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		seen++
		if seen > 10000 {
			for _, key := range []string{"vulnerability.id", "vulnerability.severity"} {
				field := fields[key]
				field.Complete = false
				fields[key] = field
			}
			break
		}
		var id, cwe, severity, path string
		if err := rows.Scan(&id, &cwe, &severity, &path); err != nil {
			return err
		}
		addAlertValues(fields, "vulnerability.id", path, "", id)
		addAlertValues(fields, "vulnerability.severity", path, "", severity)
		if cwe != "" {
			parts := strings.Split(cwe, ",")
			for index := range parts {
				parts[index] = strings.TrimSpace(parts[index])
			}
			addAlertValues(fields, "vulnerability.cwe", path, "", parts...)
		}
	}
	return rows.Err()
}
