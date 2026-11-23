package app

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"

	"binaryscan.local/backend/internal/checkrules"
)

func TestFourSourceSectionsKeepLegacyFindingsAndConfigurationCoverage(t *testing.T) {
	runs := []map[string]any{
		{"id": "new", "kind": "c_check", "status": "complete", "selection": &checkrules.Selection{Categories: map[string]string{
			"code": checkrules.CodeDefect, "malicious": checkrules.MaliciousCode,
			"secret": checkrules.SensitiveInformation, "config": checkrules.ConfigurationSecurity,
		}}},
		{"id": "old", "kind": "java_check", "status": "complete"},
	}
	findings := []map[string]any{
		{"runId": "new", "ruleId": "malicious", "title": "suspicious unique"},
		{"runId": "old", "ruleId": "code", "title": "historic unique"},
	}
	coverage := map[string]any{"new": map[string]any{"status": "no_input"}}
	sections := sourceReportSections(runs, findings, coverage)
	if len(sections) != 4 || sections[1]["findingCount"] != 1 || sections[3]["findingCount"] != 0 {
		t.Fatalf("sections=%+v", sections)
	}
	snapshot := map[string]any{"sections": sections, "findings": findings, "runs": runs}
	inspect := func(content string) {
		t.Helper()
		for _, token := range []string{"普通二进制代码缺陷报告", "恶意代码报告", "敏感信息报告", "配置安全报告", "无配置输入", "historic unique"} {
			if !strings.Contains(content, token) {
				t.Fatalf("missing %s", token)
			}
		}
		if strings.Count(content, "suspicious unique") != 1 {
			t.Fatalf("duplicate section finding")
		}
	}
	inspect(string(buildHTMLReport(snapshot)))
	doc, err := buildDOCXReport(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := archive.Open("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	inspect(string(body))
}
