package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"binaryscan.local/backend/internal/checkrules"
	"binaryscan.local/backend/internal/frameworks"
	"binaryscan.local/backend/internal/identity"
	"binaryscan.local/backend/internal/job"
	"binaryscan.local/backend/internal/jvmarchive"
	"binaryscan.local/backend/internal/storage"
)

const (
	checkerBatchFiles    = 200
	checkerBatchBytes    = 32 << 20
	checkerResponseBytes = 64 << 20
	checkerFindingLimit  = 10000
)

// checkerProject 绑定数据库中的源码项目身份与磁盘 manifest 摘要，作为调用外部 checker 前的信任锚。
type checkerProject struct {
	id             string
	taskID         string
	decompileRunID string
	sourceKind     string
	language       string
	quality        string
	storageKey     string
	manifestSHA256 []byte
	selection      *checkrules.Selection
	input          spotBugsInput
	frameworks     *frameworks.Snapshot
}

type checkerSource struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type checkerRequest struct {
	Version        string          `json:"version"`
	ProjectID      string          `json:"projectId"`
	Language       string          `json:"language"`
	Files          []checkerSource `json:"files"`
	RuleIDs        []string        `json:"ruleIds,omitempty"`
	CatalogVersion string          `json:"catalogVersion,omitempty"`
}

type checkerFinding struct {
	configSource *checkerSourceEvidence
	RuleID       string         `json:"ruleId"`
	Severity     string         `json:"severity"`
	CWE          string         `json:"cwe"`
	Path         string         `json:"path"`
	Line         int            `json:"line"`
	Column       int            `json:"column"`
	Title        string         `json:"title"`
	Message      string         `json:"message"`
	Evidence     map[string]any `json:"evidence"`
}

type checkerResponse struct {
	Version              string              `json:"version"`
	ProjectID            string              `json:"projectId"`
	Status               string              `json:"status"`
	Findings             []checkerFinding    `json:"findings"`
	Diagnostics          []string            `json:"diagnostics"`
	CatalogVersion       string              `json:"catalogVersion"`
	AppliedRuleIDs       []string            `json:"appliedRuleIds"`
	Coverage             *checkerCoverage    `json:"coverage,omitempty"`
	DiagnosticDetails    []checkerDiagnostic `json:"diagnosticDetails,omitempty"`
	FindingsTruncated    bool                `json:"findingsTruncated,omitempty"`
	DiagnosticsTruncated bool                `json:"diagnosticsTruncated,omitempty"`
	ModelSummary         map[string]any      `json:"modelSummary,omitempty"`
}

type checkerSourceEvidence struct {
	file  storage.ManifestFile
	lines []string
}

type validatedCheckerFinding struct {
	finding          checkerFinding
	source           checkerSourceEvidence
	startLine        int
	startColumn      int
	endLine          int
	endColumn        int
	snippet          string
	snippetStartLine int
}

// check 把 checker 服务视为不可信外部边界。发送前会逐个验证源码路径、普通文件类型、大小、
// SHA-256 和行数；返回后再验证项目身份、路径及 Monaco UTF-16 坐标。无效 finding 不入库，
// 而是转为诊断并把结果标为 partial。最终 findings、证据制品元数据和运行状态在同一 fence 内替换。
func (e *Executor) check(ctx context.Context, claim job.Claim) error {
	project, err := e.loadCheckerProject(ctx, claim.RunID)
	if err != nil {
		return err
	}
	if project.quality == "bytecode_only" {
		return fmt.Errorf("checker requires source code")
	}
	url, err := e.checkerURL(project.language)
	if err != nil {
		return err
	}
	if project.selection != nil {
		if err := validateCheckerSelection(ctx, url, project.language, project.selection); err != nil {
			return err
		}
	}
	projectRoot, manifest, err := e.openProject(project)
	if err != nil {
		return err
	}
	totalFiles := int64(0)
	for _, file := range manifest.Files {
		if file.Language == project.language {
			totalFiles++
		}
	}
	job.ReportProgress(ctx, "preparing", 0, totalFiles, "files")
	processedFiles := int64(0)
	client := &http.Client{Timeout: 20 * time.Minute}
	allFindings := make([]checkerFinding, 0)
	responses := make([]checkerResponse, 0)
	diagnostics := make([]string, 0)
	sources := make(map[string]checkerSourceEvidence, len(manifest.Files))
	partial := project.quality != "source"
	var javaSession *javaProjectSession
	if project.language == "java" {
		snapshot, detectErr := e.detectJavaFrameworks(ctx, project, manifest)
		if detectErr != nil {
			partial = true
			diagnostics = append(diagnostics, "Java framework evidence unavailable; non-null framework assumptions were disabled: "+truncate(detectErr.Error(), 768))
		} else {
			project.frameworks = &snapshot
			for _, message := range snapshot.Diagnostics {
				partial = true
				diagnostics = append(diagnostics, "Java framework evidence: "+truncate(message, 768))
			}
			if len(snapshot.Conflicts) > 0 {
				partial = true
				diagnostics = append(diagnostics, "Java framework metadata contains conflicting versions; affected non-null contracts were disabled")
			}
		}
		javaSession, err = createJavaProject(ctx, client, url, project, manifest, claim.RunID)
		if errors.Is(err, errJavaProjectLimit) {
			partial = true
			diagnostics = append(diagnostics, "Java project input limit reached; cross-method analysis was skipped; only bounded per-file checks were performed")
		} else if err != nil {
			return err
		}
		if javaSession != nil {
			defer javaSession.close()
			if manifest.JavaTypeIndex != nil {
				body, readErr := storage.ReadJavaTypeIndex(projectRoot, manifest)
				if readErr != nil {
					return readErr
				}
				if err := javaSession.upload(ctx, []checkerSource{{Path: manifest.JavaTypeIndex.Path, Content: string(body)}}); err != nil {
					return err
				}
			} else if project.sourceKind == "jvm" && project.input.detectedFormat.String != "apk" && project.input.detectedFormat.String != "dex" {
				partial = true
				diagnostics = append(diagnostics, "Java type and resource context is absent in this historical project; decompile the original again to enable dependency/configuration/XML analysis")
			}
		}
	}
	batch := make([]checkerSource, 0, checkerBatchFiles)
	batchBytes := 0
	// 文件数与请求字节数共同控制批次，避免大型源码项目形成无界请求；总 finding 数另设全局上限。
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if javaSession != nil {
			if err := javaSession.upload(ctx, batch); err != nil {
				return err
			}
			processedFiles += int64(len(batch))
			job.ReportProgress(ctx, "uploading", processedFiles, totalFiles, "files")
			batch = make([]checkerSource, 0, checkerBatchFiles)
			batchBytes = 0
			return nil
		}
		request := checkerRequest{
			Version: "checker-v1", ProjectID: project.id, Language: project.language, Files: batch,
		}
		if project.selection != nil {
			request.RuleIDs = checkerSourceRuleIDs(project.selection)
			request.CatalogVersion = project.selection.CatalogVersion
		}
		response, err := callChecker(ctx, client, url, request)
		if err != nil {
			return err
		}
		if response.Status == "partial" {
			partial = true
		}
		processedFiles += int64(len(batch))
		job.ReportProgress(ctx, "analyzing", processedFiles, totalFiles, "files")
		responses = append(responses, response)
		diagnostics = append(diagnostics, response.Diagnostics...)
		batch = make([]checkerSource, 0, checkerBatchFiles)
		batchBytes = 0
		remaining := checkerFindingLimit - len(allFindings)
		if len(response.Findings) > remaining {
			response.Findings = response.Findings[:remaining]
			partial = true
			diagnostics = append(diagnostics, "JAVA_FINDING_LIMIT: findings exceeded the run finding limit")
		}
		allFindings = append(allFindings, response.Findings...)
		return nil
	}

	for _, source := range manifest.Files {
		if source.Language != project.language {
			continue
		}
		cleaned, err := storage.CleanRelativePath(source.Path)
		if err != nil {
			return fmt.Errorf("invalid project manifest path: %w", err)
		}
		filename := filepath.Join(projectRoot, filepath.FromSlash(cleaned))
		info, err := os.Lstat(filename)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("project source is not a regular file: %s", cleaned)
		}
		fileLimit := int64(4 << 20)
		if project.language == "java" && cleaned == jvmarchive.TypeIndexPath {
			fileLimit = 24 << 20
		}
		if info.Size() > fileLimit {
			partial = true
			diagnostics = append(diagnostics, cleaned+": source exceeds checker file limit")
			continue
		}
		file, err := os.Open(filename)
		if err != nil {
			return err
		}
		body, readErr := io.ReadAll(io.LimitReader(file, fileLimit+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || int64(len(body)) > fileLimit {
			return fmt.Errorf("read project source %s: read=%v close=%v", cleaned, readErr, closeErr)
		}
		if int64(len(body)) != source.SizeBytes || !strings.EqualFold(
			fmt.Sprintf("%x", sha256.Sum256(body)), source.SHA256,
		) {
			return fmt.Errorf("project source does not match manifest: %s", cleaned)
		}
		lines := strings.Split(string(body), "\n")
		if source.ID == "" || source.LineCount != len(lines) {
			return fmt.Errorf("project source metadata does not match manifest: %s", cleaned)
		}
		sources[cleaned] = checkerSourceEvidence{file: source, lines: lines}
		if len(batch) >= checkerBatchFiles || batchBytes+len(body) > checkerBatchBytes {
			if err := flush(); err != nil {
				return err
			}
		}
		batch = append(batch, checkerSource{Path: cleaned, Content: string(body)})
		batchBytes += len(body)
	}
	if err := flush(); err != nil {
		return err
	}
	if javaSession != nil {
		job.ReportProgress(ctx, "indexing", 0, totalFiles, "files")
		response, err := javaSession.analyze(ctx)
		if err != nil {
			return err
		}
		if !verifyJavaModelSummary(response.ModelSummary, project.frameworks, sources) {
			response.ModelSummary = nil
			partial = true
			diagnostics = append(diagnostics, "Java checker returned unverifiable framework proof metadata; invalid model evidence was omitted")
		}
		partial = partial || response.Status == "partial"
		responses = append(responses, response)
		diagnostics = append(diagnostics, response.Diagnostics...)
		allFindings = append(allFindings, response.Findings...)
		// Release the remote project as soon as source analysis completes.
		javaSession.close()
	}

	configFindings, configCoverage, err := e.checkConfiguration(ctx, project, sources)
	if err != nil {
		return err
	}
	if len(configFindings) > checkerFindingLimit-len(allFindings) {
		configFindings = configFindings[:checkerFindingLimit-len(allFindings)]
		configCoverage.Status = "partial"
	}
	allFindings = append(allFindings, configFindings...)
	if configCoverage != nil && (configCoverage.Status == "partial" || configCoverage.Status == "unavailable") {
		partial = true
	}
	sensitivePaths := make(map[string]bool)
	for _, finding := range allFindings {
		if finding.Evidence["redactSnippet"] == true || project.selection != nil &&
			project.selection.Categories[finding.RuleID] == checkrules.SensitiveInformation {
			sensitivePaths[finding.Path] = true
		}
	}

	job.ReportProgress(ctx, "publishing", 0, 1, "steps")
	validated := make([]validatedCheckerFinding, 0, len(allFindings))
	for _, finding := range allFindings {
		if finding.configSource != nil {
			validated = append(validated, validatedCheckerFinding{
				finding: finding, source: *finding.configSource, startLine: finding.Line,
				startColumn: 1, endLine: finding.Line, endColumn: 1,
			})
			continue
		}
		cleaned, cleanErr := storage.CleanRelativePath(finding.Path)
		source, exists := sources[cleaned]
		if cleanErr != nil || !exists {
			partial = true
			diagnostics = append(diagnostics, truncate(finding.Path, 1024)+": checker returned an unknown source path")
			continue
		}
		line := finding.Line
		column := finding.Column
		if column <= 0 {
			column = 1
		}
		if line <= 0 || line > len(source.lines) {
			partial = true
			diagnostics = append(diagnostics, cleaned+": checker returned an out-of-range source location")
			continue
		}
		endColumn, locationOK := utf16FindingEndColumn(source.lines[line-1], column)
		if !locationOK {
			partial = true
			diagnostics = append(diagnostics, cleaned+": checker returned an out-of-range source location")
			continue
		}
		snippet, snippetStart := sourceSnippet(source.lines, line, 2)
		if sensitivePaths[cleaned] {
			snippet = "[此文件含敏感信息，检测结果中的源码片段已脱敏]"
			snippetStart = line
		}
		if project.language == "java" && !verifyJavaNullnessTrace(finding.Evidence, sources) {
			partial = true
			diagnostics = append(diagnostics, cleaned+": checker returned an unverifiable nullness trace; invalid steps were omitted")
		}
		finding.Path = cleaned
		validated = append(validated, validatedCheckerFinding{
			finding: finding, source: source, startLine: line, startColumn: column,
			endLine: line, endColumn: endColumn, snippet: snippet, snippetStartLine: snippetStart,
		})
	}

	artifact := map[string]any{
		"schema": "checker-evidence-v1", "projectId": project.id, "language": project.language,
		"responses": responses,
	}
	metadata := map[string]any{
		"projectId": project.id, "language": project.language, "batchCount": len(responses),
	}
	if configCoverage != nil {
		artifact["configurationCoverage"] = configCoverage
		artifact["configurationFindings"] = configFindings
		metadata["configurationCoverage"] = configCoverage
	}

	if project.frameworks != nil {
		artifact["frameworkEvidence"] = project.frameworks
		metadata["frameworkEvidence"] = project.frameworks
	}
	// Java analysis is source-only. Historical bytecode artifacts remain readable.
	validatedCount := len(validated)
	findingCount := validatedCount
	if project.language == "java" && manifest.JVMArchive != nil {
		for _, diagnostic := range manifest.JVMArchive.Diagnostics {
			partial = true
			diagnostics = append(diagnostics, "Java module coverage: "+diagnostic)
		}
	}
	artifact["diagnostics"] = diagnostics
	artifact["validatedFindingCount"] = validatedCount
	metadata["diagnosticCount"] = len(diagnostics)
	metadata["findingCount"] = findingCount
	if project.language == "java" {
		summary := javaAnalysisSummary(manifest, responses, diagnostics, spotBugsResponse{}, partial)
		if project.frameworks != nil {
			summary["frameworkEvidence"] = project.frameworks
		}
		artifact["analysisSummary"] = summary
		metadata["analysisSummary"] = summary
	}
	artifactBody, err := json.MarshalIndent(artifact, "", "  ")
	if err != nil {
		return fmt.Errorf("encode checker evidence: %w", err)
	}
	artifactFile, err := os.CreateTemp(e.cfg.Worker.WorkRoot, "checker-evidence-*.json")
	if err != nil {
		return fmt.Errorf("create checker evidence: %w", err)
	}
	artifactPath := artifactFile.Name()
	defer os.Remove(artifactPath)
	if _, err := artifactFile.Write(artifactBody); err != nil {
		artifactFile.Close()
		return fmt.Errorf("write checker evidence: %w", err)
	}
	if err := artifactFile.Sync(); err != nil {
		artifactFile.Close()
		return fmt.Errorf("sync checker evidence: %w", err)
	}
	if err := artifactFile.Close(); err != nil {
		return fmt.Errorf("close checker evidence: %w", err)
	}
	artifactID, err := identity.UUID()
	if err != nil {
		return err
	}
	artifactSHA := sha256.Sum256(artifactBody)
	artifactMetadata, _ := json.Marshal(metadata)

	return e.jobs.WithFence(ctx, claim, func(tx *sql.Tx) error {
		artifactKey, artifactSize, err := publishArtifact(
			e.cfg.Worker.ArtifactRoot, project.taskID, claim.RunID, claim.FencingToken,
			"checker-response.json", artifactPath,
		)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM findings WHERE run_id = ?", claim.RunID); err != nil {
			return fmt.Errorf("replace checker findings: %w", err)
		}
		statement, err := tx.PrepareContext(ctx, `INSERT INTO findings
			(task_id, run_id, source_project_id, source_file_id, finding_type, language,
			 severity, rule_id, cwe, logical_path, start_line, start_column, end_line,
			 end_column, title, message, snippet, snippet_start_line, details)
			VALUES (?, ?, ?, NULLIF(?, ''), 'code', ?, ?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer statement.Close()
		for _, finding := range validated {
			if project.language == "java" {
				if finding.finding.Evidence == nil {
					finding.finding.Evidence = make(map[string]any)
				}
				finding.finding.Evidence["engine"] = "java-checker"
			}
			evidence, _ := json.Marshal(finding.finding.Evidence)
			if _, err := statement.ExecContext(ctx, project.taskID, claim.RunID, project.id, finding.source.file.ID,
				project.language, normalizeSeverity(finding.finding.Severity), truncate(finding.finding.RuleID, 128),
				truncate(finding.finding.CWE, 32), truncate(finding.finding.Path, 1024),
				finding.startLine, finding.startColumn, finding.endLine, finding.endColumn,
				truncate(finding.finding.Title, 512), truncate(finding.finding.Message, 8192),
				nullableCheckerSnippet(finding.snippet), nullableCheckerLine(finding.snippetStartLine), evidence); err != nil {
				return fmt.Errorf("insert checker finding: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO run_artifacts
			(id, task_id, run_id, artifact_kind, media_type, storage_key, size_bytes,
			 sha256, schema_version, state, metadata)
			VALUES (?, ?, ?, 'checker-response-json', 'application/json', ?, ?, ?,
			 'checker-evidence-v1', 'ready', ?)
			ON DUPLICATE KEY UPDATE storage_key = VALUES(storage_key), size_bytes = VALUES(size_bytes),
			 sha256 = VALUES(sha256), schema_version = VALUES(schema_version), state = 'ready',
			 metadata = VALUES(metadata), deleted_at = NULL`, artifactID, project.taskID, claim.RunID,
			artifactKey, artifactSize, artifactSHA[:], artifactMetadata); err != nil {
			return fmt.Errorf("record checker artifact: %w", err)
		}
		quality := "source"
		if partial {
			quality = "partial_source"
		}
		rulesetVersion := "checker-v1"
		if project.selection != nil {
			rulesetVersion = project.selection.CatalogVersion
		}
		if _, err := tx.ExecContext(ctx, `UPDATE runs
            SET result_quality = ?, tool_name = ?, ruleset_version = ? WHERE id = ?`,
			quality, project.language+"-checker", rulesetVersion, claim.RunID); err != nil {
			return fmt.Errorf("record checker runtime: %w", err)
		}
		message := fmt.Sprintf("%s 源码检查完成，发现 %d 条问题", strings.ToUpper(project.language), findingCount)
		if _, err := tx.ExecContext(ctx, `INSERT INTO task_events
            (task_id, event_type, message) VALUES (?, 'check.complete', ?)`, project.taskID, message); err != nil {
			return fmt.Errorf("record checker completion: %w", err)
		}
		return nil
	})
}

func nullableCheckerSnippet(snippet string) any {
	if snippet == "" {
		return nil
	}
	return snippet
}

func nullableCheckerLine(line int) any {
	if line == 0 {
		return nil
	}
	return line
}

// Configuration-only rules run against verified resources in Scanner.
func checkerSourceRuleIDs(selection *checkrules.Selection) []string {
	result := make([]string, 0, len(selection.EnabledRuleIDs))
	for _, id := range selection.EnabledRuleIDs {
		if selection.Categories[id] != checkrules.ConfigurationSecurity {
			result = append(result, id)
		}
	}
	return result
}

func validateCheckerSelection(ctx context.Context, url, language string, selection *checkrules.Selection) error {
	catalog, err := checkrules.Fetch(ctx, url, language)
	if err != nil {
		return job.Retryable(err, 15*time.Second)
	}
	actual, err := checkrules.Select(catalog, selection.EnabledRuleIDs, selection.CatalogVersion, false)
	if err != nil {
		return err
	}
	if !checkrules.Same(actual, selection) {
		return checkrules.ErrSelection
	}
	return nil
}

func (e *Executor) loadCheckerProject(ctx context.Context, runID string) (checkerProject, error) {
	var project checkerProject
	var request []byte
	err := e.db.QueryRowContext(ctx, `SELECT p.id, p.task_id, p.run_id, p.source_kind,
		p.language, p.result_quality, p.root_storage_key, p.manifest_sha256, r.request,
		p.input_blob_id, f.detected_format, f.logical_path, b.storage_key, b.size_bytes, b.sha256
		FROM runs r JOIN source_projects p ON p.id = r.subject_id AND p.task_id = r.task_id
		LEFT JOIN file_nodes f ON f.id = p.file_node_id AND f.task_id = p.task_id AND f.node_kind = 'file'
		LEFT JOIN blobs b ON b.id = p.input_blob_id AND b.id = f.blob_id AND b.state = 'ready'
		WHERE r.id = ? AND r.subject_type = 'source_project' AND p.state = 'ready'`, runID).Scan(
		&project.id, &project.taskID, &project.decompileRunID, &project.sourceKind,
		&project.language, &project.quality, &project.storageKey, &project.manifestSHA256, &request,
		&project.input.blobID, &project.input.detectedFormat, &project.input.logicalPath, &project.input.storageKey,
		&project.input.sizeBytes, &project.input.sha256)
	if err != nil {
		return checkerProject{}, fmt.Errorf("load checker source project: %w", err)
	}
	project.selection, err = checkrules.FromRequest(request)
	if err != nil {
		return checkerProject{}, err
	}
	if project.selection != nil && project.selection.Language != project.language {
		return checkerProject{}, checkrules.ErrSelection
	}
	return project, nil
}

func (e *Executor) checkerURL(language string) (string, error) {
	var value string
	switch language {
	case "c":
		value = e.cfg.Worker.CCheckerURL
	case "java":
		value = e.cfg.Worker.JavaCheckerURL
	case "python":
		value = e.cfg.Worker.PythonCheckerURL
	}
	value = strings.TrimRight(strings.TrimSpace(value), "/")
	if value == "" {
		return "", fmt.Errorf("%s checker URL is not configured", language)
	}
	return value + "/v1/check", nil
}

// openProject 从数据库允许的 source kind 推导根目录，拒绝链接目录，并核验 project.json 摘要及
// 项目/反编译运行/语言身份。后续仍逐文件验摘要，防止 manifest 有效但源码内容被替换。
func (e *Executor) openProject(project checkerProject) (string, storage.Manifest, error) {
	if project.sourceKind != "native" && project.sourceKind != "jvm" && project.sourceKind != "pyc" {
		return "", storage.Manifest{}, fmt.Errorf("invalid source project kind")
	}
	key, err := storage.CleanRelativePath(project.storageKey)
	if err != nil {
		return "", storage.Manifest{}, err
	}
	root := filepath.Join(e.cfg.Worker.ProjectRoot, project.sourceKind, filepath.FromSlash(key))
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", storage.Manifest{}, fmt.Errorf("source project root is unavailable")
	}
	body, err := os.ReadFile(filepath.Join(root, "project.json"))
	if err != nil {
		return "", storage.Manifest{}, fmt.Errorf("read source project manifest: %w", err)
	}
	var manifest storage.Manifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return "", storage.Manifest{}, fmt.Errorf("parse source project manifest: %w", err)
	}
	digest := sha256.Sum256(body)
	if len(project.manifestSHA256) != len(digest) || !bytes.Equal(project.manifestSHA256, digest[:]) {
		return "", storage.Manifest{}, fmt.Errorf("source project manifest digest does not match database record")
	}
	maxSourceFiles := storage.MaxSourceFiles
	if project.sourceKind == "jvm" {
		maxSourceFiles = storage.MaxJVMSourceFiles
	}
	if manifest.Version != "project-v2" || manifest.ProjectID != project.id ||
		manifest.RunID != project.decompileRunID || manifest.Language != project.language ||
		len(manifest.Files) > maxSourceFiles {
		return "", storage.Manifest{}, fmt.Errorf("source project manifest does not match database record")
	}
	return root, manifest, nil
}

func sourceSnippet(lines []string, line, radius int) (string, int) {
	start := line - radius
	if start < 1 {
		start = 1
	}
	end := line + radius
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start-1:end], "\n"), start
}

// utf16FindingEndColumn 校验 checker-v1 返回的 Monaco 列号，并给出覆盖当前位置 Unicode 标量的
// 右开结束列。Monaco 使用从 1 开始的 UTF-16 code unit 偏移：补充平面字符占两列，BMP 字符占一列。
func utf16FindingEndColumn(line string, startColumn int) (int, bool) {
	maxColumn := utf16CodeUnitCount(line) + 1
	if startColumn < 1 || startColumn > maxColumn {
		return 0, false
	}
	if startColumn == maxColumn {
		return maxColumn, true
	}
	targetOffset := startColumn - 1
	consumed := 0
	for _, character := range line {
		width := 1
		if character > 0xffff {
			width = 2
		}
		next := consumed + width
		if targetOffset == consumed {
			return next + 1, true
		}
		if targetOffset < next {
			// 代理对两个 code unit 之间不是稳定的源码字符边界，拒绝把 finding 锚定在这里。
			return 0, false
		}
		consumed = next
	}
	return maxColumn, true
}

func utf16CodeUnitCount(value string) int {
	count := 0
	for _, character := range value {
		count++
		if character > 0xffff {
			count++
		}
	}
	return count
}

// callChecker 对协议和响应体大小做严格校验。网络/读取错误以及 408、429、5xx 表示依赖暂不可用，
// 可交给 worker 延迟重试；其他 HTTP 或 checker-v1 契约错误视为确定性失败，避免无意义重放。
func callChecker(ctx context.Context, client *http.Client, url string, request checkerRequest) (checkerResponse, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return checkerResponse{}, err
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return checkerResponse{}, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := client.Do(httpRequest)
	if err != nil {
		return checkerResponse{}, job.Retryable(fmt.Errorf("call checker: %w", err), 15*time.Second)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, checkerResponseBytes+1))
	if err != nil {
		return checkerResponse{}, job.Retryable(fmt.Errorf("read checker response: %w", err), 15*time.Second)
	}
	if len(responseBody) > checkerResponseBytes {
		return checkerResponse{}, fmt.Errorf("checker response exceeds the supported size")
	}
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusBadRequest && request.CatalogVersion != "" {
			if current, err := checkrules.Fetch(ctx, url, request.Language); err == nil && current.CatalogVersion != request.CatalogVersion {
				return checkerResponse{}, checkrules.ErrVersion
			}
		}
		if response.StatusCode == http.StatusRequestTimeout || response.StatusCode == http.StatusTooManyRequests ||
			response.StatusCode >= http.StatusInternalServerError {
			return checkerResponse{}, job.Retryable(
				fmt.Errorf("checker returned HTTP %d: %s", response.StatusCode, truncate(string(responseBody), 1024)),
				15*time.Second,
			)
		}
		return checkerResponse{}, fmt.Errorf("checker returned HTTP %d: %s", response.StatusCode, truncate(string(responseBody), 1024))
	}
	return decodeCheckerResponse(responseBody, request)
}

func decodeCheckerResponse(responseBody []byte, request checkerRequest) (checkerResponse, error) {
	var result checkerResponse
	if err := json.Unmarshal(responseBody, &result); err != nil {
		return checkerResponse{}, fmt.Errorf("parse checker response: %w", err)
	}
	if result.Version != "checker-v1" || result.ProjectID != request.ProjectID ||
		(result.Status != "complete" && result.Status != "partial") || len(result.Findings) > checkerFindingLimit ||
		len(result.Diagnostics) > 1000 || len(result.DiagnosticDetails) > 1000 {
		return checkerResponse{}, fmt.Errorf("checker response violates checker-v1")
	}
	if result.Coverage != nil && !result.Coverage.valid() {
		return checkerResponse{}, fmt.Errorf("checker response contains invalid coverage statistics")
	}
	if result.ModelSummary != nil {
		encoded, err := json.Marshal(result.ModelSummary)
		if err != nil || len(encoded) > 1<<20 {
			return checkerResponse{}, fmt.Errorf("checker framework model evidence exceeds the supported limit")
		}
	}
	for _, diagnostic := range result.Diagnostics {
		if len(diagnostic) > 8192 || strings.ContainsRune(diagnostic, '\x00') {
			return checkerResponse{}, fmt.Errorf("checker response contains an invalid diagnostic")
		}
	}
	for _, detail := range result.DiagnosticDetails {
		if len(detail.Code) > 128 || len(detail.Path) > 1024 || len(detail.Message) > 8192 || detail.Line < 0 || detail.Column < 0 {
			return checkerResponse{}, fmt.Errorf("checker response contains an invalid diagnostic detail")
		}
	}
	if request.CatalogVersion != "" {
		expected, err := checkrules.Normalize(request.RuleIDs)
		if err != nil {
			return checkerResponse{}, err
		}
		if result.CatalogVersion != request.CatalogVersion {
			return checkerResponse{}, checkrules.ErrVersion
		}
		applied, err := checkrules.Normalize(result.AppliedRuleIDs)
		if err != nil || len(applied) != len(expected) {
			return checkerResponse{}, checkrules.ErrSelection
		}
		allowed := map[string]bool{}
		for i, id := range expected {
			if applied[i] != id {
				return checkerResponse{}, checkrules.ErrSelection
			}
			allowed[id] = true
		}
		for _, finding := range result.Findings {
			if !allowed[finding.RuleID] {
				return checkerResponse{}, checkrules.ErrSelection
			}
		}
	}
	return result, nil
}
