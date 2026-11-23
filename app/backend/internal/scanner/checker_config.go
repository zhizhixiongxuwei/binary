package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"binaryscan.local/backend/internal/checkrules"
	"binaryscan.local/backend/internal/frameworks"
	"binaryscan.local/backend/internal/storage"
	"gopkg.in/yaml.v3"
)

const configFileLimit = 1 << 20
const configTotalLimit = 16 << 20
const configCountLimit = 256

var errConfigInput = errors.New("invalid or unsupported configuration input")

type configFileCoverage struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
	Status string `json:"status"`
}

type configurationCoverage struct {
	Status  string               `json:"status"`
	Files   []configFileCoverage `json:"files"`
	Omitted int                  `json:"omitted,omitempty"`
}

type configInput struct {
	path    string
	origin  string
	sha     string
	entryID string
	data    []byte
}

type configValue struct {
	text string
	line int
}

type configDocument map[string]configValue

type configHit struct {
	rule, key, cwe, severity, title string
	line                            int
}

func configExtension(filename, language string) bool {
	switch strings.ToLower(path.Ext(filename)) {
	case ".yaml", ".yml", ".json":
		return true
	case ".conf", ".ini":
		return language == "c"
	case ".properties":
		return language == "java"
	default:
		return false
	}
}

func configKey(key string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(key)))
}

func configFileDocuments(filename string, data []byte) ([]configDocument, error) {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, errConfigInput
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	ext := strings.ToLower(path.Ext(filename))
	if ext == ".ini" || ext == ".conf" || ext == ".properties" {
		document, err := flatConfigDocument(string(data), ext == ".properties")
		return []configDocument{document}, err
	}
	if ext == ".json" && !json.Valid(data) {
		return nil, errConfigInput
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	documents := []configDocument{}
	for {
		var root yaml.Node
		err := decoder.Decode(&root)
		if err == io.EOF {
			return documents, nil
		}
		if err != nil || len(documents) >= 128 || len(root.Content) != 1 {
			return nil, errConfigInput
		}
		document := make(configDocument)
		if root.Content[0].Kind != yaml.MappingNode || flattenConfig(&root, "", document, 0) != nil {
			return nil, errConfigInput
		}
		documents = append(documents, document)
	}
}

func flatConfigDocument(data string, properties bool) (configDocument, error) {
	document := make(configDocument)
	section := ""
	lines := strings.Split(data, "\n")
	for index := 0; index < len(lines); index++ {
		line := strings.TrimSpace(lines[index])
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || properties && strings.HasPrefix(line, "!") {
			continue
		}
		lineNumber := index + 1
		for properties && (len(line)-len(strings.TrimRight(line, "\\")))%2 == 1 {
			index++
			if index == len(lines) {
				return nil, errConfigInput
			}
			line = strings.TrimSuffix(line, "\\") + strings.TrimLeft(lines[index], " \t\r")
		}
		if !properties && strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		split := strings.IndexAny(line, "=:")
		if properties {
			if space := strings.IndexAny(line, " \t"); space >= 0 && (split == -1 || space < split) {
				split = space
			}
		}
		if split <= 0 {
			return nil, errConfigInput
		}
		key := strings.TrimSpace(line[:split])
		value := strings.TrimSpace(line[split+1:])
		if properties && (line[split] == ' ' || line[split] == '\t') {
			value = strings.TrimSpace(strings.TrimLeft(value, "=:"))
		}
		if section != "" {
			key = section + "." + key
		}
		if !properties {
			if comment := strings.IndexAny(value, "#;"); comment > 0 && (value[comment-1] == ' ' || value[comment-1] == '\t') && value[0] != '\'' && value[0] != '"' {
				value = strings.TrimSpace(value[:comment])
			}
			if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[len(value)-1] {
				value = value[1 : len(value)-1]
			}
		}
		if err := addConfigValue(document, key, value, lineNumber); err != nil {
			return nil, err
		}
	}
	return document, nil
}

func addConfigValue(document configDocument, key, value string, line int) error {
	key = configKey(key)
	if key == "" || len(document) >= 10000 {
		return errConfigInput
	}
	if _, exists := document[key]; exists {
		return errConfigInput
	}
	document[key] = configValue{value, line}
	return nil
}

func flattenConfig(node *yaml.Node, prefix string, document configDocument, depth int) error {
	if depth > 48 {
		return errConfigInput
	}
	switch node.Kind {
	case yaml.DocumentNode:
		return flattenConfig(node.Content[0], prefix, document, depth+1)
	case yaml.MappingNode:
		keys := make(map[string]bool, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value == "" {
				return errConfigInput
			}
			canonical := configKey(key.Value)
			if keys[canonical] {
				return errConfigInput
			}
			keys[canonical] = true
			name := key.Value
			if prefix != "" {
				name = prefix + "." + name
			}
			if err := flattenConfig(node.Content[i+1], name, document, depth+1); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if node.Tag != "!!null" {
			return addConfigValue(document, prefix, node.Value, node.Line)
		}
	case yaml.SequenceNode:
		var values []string
		for i, item := range node.Content {
			if item.Kind != yaml.ScalarNode {
				if err := flattenConfig(item, fmt.Sprintf("%s[%d]", prefix, i), document, depth+1); err != nil {
					return err
				}
				continue
			}
			values = append(values, item.Value)
		}
		if len(values) > 0 {
			return addConfigValue(document, prefix, strings.Join(values, ","), node.Line)
		}
	default:
		return errConfigInput
	}
	return nil
}

func fixedConfigSecret(value string) bool {
	value = strings.TrimSpace(value)
	for depth := 0; strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}"); depth++ {
		if depth == 8 {
			return false
		}
		_, fallback, ok := strings.Cut(value[2:len(value)-1], ":")
		if !ok {
			return false
		}
		value = strings.TrimSpace(fallback)
	}
	switch strings.ToLower(value) {
	case "", "null", "none", "redacted", "[redacted]", "***", "your_password", "your_token", "your_api_key":
		return false
	}
	return !strings.Contains(value, "$") && !strings.HasPrefix(value, "<")
}

func nonLoopbackBind(value string) bool {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	if value == "*" {
		return true
	}
	ip := net.ParseIP(strings.Trim(value, "[]"))
	return ip != nil && !ip.IsLoopback()
}

func actuatorExposure(include, exclude string) bool {
	list := func(value string) map[string]bool {
		set := make(map[string]bool)
		for _, name := range strings.Split(value, ",") {
			set[strings.ToLower(strings.TrimSpace(name))] = true
		}
		return set
	}
	in, out := list(include), list(exclude)
	if out["*"] {
		return false
	}
	for _, endpoint := range []string{"env", "heapdump", "configprops", "logfile", "shutdown", "beans", "mappings", "threaddump", "loggers"} {
		if (in["*"] || in[endpoint]) && !out[endpoint] {
			return true
		}
	}
	return false
}

func configFindings(document configDocument, language string) ([]configHit, bool) {
	var hits []configHit
	applicable := false
	get := func(key string) string {
		value, ok := document[configKey(key)]
		applicable = applicable || ok
		return strings.TrimSpace(value.text)
	}
	equal := func(key, value string) bool { return strings.EqualFold(get(key), value) }
	add := func(rule, key, cwe, severity, title string) {
		hits = append(hits, configHit{language + "-" + rule, key, cwe, severity, title, document[configKey(key)].line})
	}
	if language == "c" {
		if equal("server.debug", "true") {
			add("config-debug-enabled", "server.debug", "CWE-489", "medium", "开启服务调试")
		}
		enabled := equal("management.enabled", "true")
		bind := get("management.bind")
		noAuth := equal("management.auth.enabled", "false")
		if enabled && nonLoopbackBind(bind) && noAuth {
			add("config-management-no-auth", "management.auth.enabled", "CWE-306", "high", "管理接口对外监听且无认证")
		}
		if equal("tls.verify_peer", "false") {
			add("config-tls-peer-verification-disabled", "tls.verify_peer", "CWE-295", "high", "关闭 TLS 证书校验")
		}
	} else {
		if equal("server.error.include-stacktrace", "always") {
			add("config-error-stacktrace", "server.error.include-stacktrace", "CWE-209", "medium", "错误响应返回堆栈")
		}
		const exposure = "management.endpoints.web.exposure."
		if actuatorExposure(get(exposure+"include"), get(exposure+"exclude")) {
			add("config-actuator-exposure", exposure+"include", "CWE-200", "high", "Actuator 暴露敏感端点")
		}
		for _, key := range []string{"spring.cloud.gateway.httpclient.ssl.use-insecure-trust-manager", "spring.cloud.gateway.server.webflux.httpclient.ssl.use-insecure-trust-manager"} {
			if equal(key, "true") {
				add("config-tls-insecure-trust", key, "CWE-295", "high", "Gateway 使用不安全 TLS 信任管理器")
			}
		}
	}
	configurationApplicable := applicable
	passwords := []string{"auth.password", "server.auth.password", "management.auth.password"}
	connections := []string{"database.password", "db.password", "redis.password"}
	urls := []string{"database.url", "db.url", "redis.url", "connection.url"}
	tokens := []string{"auth.token", "auth.api_key", "api.token", "api.key"}
	if language == "java" {
		passwords = append(passwords, "spring.security.user.password")
		connections = append(connections, "spring.datasource.password", "spring.data.redis.password", "spring.redis.password")
		urls = append(urls, "spring.datasource.url", "spring.data.redis.url", "spring.redis.url")
	}
	for _, key := range passwords {
		if fixedConfigSecret(get(key)) {
			add("hardcoded-password", key, "CWE-259", "high", "硬编码密码")
		}
	}
	for _, key := range connections {
		if fixedConfigSecret(get(key)) {
			add("hardcoded-connection-credentials", key, "CWE-798", "high", "硬编码连接凭据")
		}
	}
	for _, key := range urls {
		raw := strings.TrimPrefix(get(key), "jdbc:")
		if address, err := url.Parse(raw); err == nil && address.Host != "" {
			password, _ := address.User.Password()
			if fixedConfigSecret(password) || fixedConfigSecret(address.Query().Get("password")) {
				add("hardcoded-connection-credentials", key, "CWE-798", "high", "硬编码连接凭据")
			}
		}
	}
	for _, key := range tokens {
		if fixedConfigSecret(get(key)) {
			add("hardcoded-token", key, "CWE-798", "high", "硬编码令牌")
		}
	}
	if language == "c" {
		for _, key := range []string{"crypto.key", "signing.key", "jwt.signing_key", "tls.private_key"} {
			value := get(key)
			isPrivate := strings.Contains(value, "PRIVATE KEY-----")
			if fixedConfigSecret(value) && (key != "tls.private_key" || isPrivate) {
				add("hardcoded-key-material", key, "CWE-321", "high", "硬编码密钥")
			}
		}
	}
	return hits, configurationApplicable
}

func configMatchesBinary(resource, sample string) bool {
	resourcePath, err := storage.CleanRelativePath(resource)
	if err != nil || resourcePath != resource || !configExtension(resourcePath, "c") || path.Dir(resource) != path.Dir(sample) {
		return false
	}
	name := path.Base(sample)
	for _, suffix := range []string{".exe", ".dll", ".so", ".dylib", ".elf", ".bin", ".o", ".a"} {
		if strings.HasSuffix(strings.ToLower(name), suffix) {
			name = name[:len(name)-len(suffix)]
			break
		}
	}
	return strings.TrimSuffix(path.Base(resource), path.Ext(resource)) == name
}

func (e *Executor) nativeConfigInputs(ctx context.Context, project checkerProject) ([]configInput, bool, int, error) {
	var importID, sample string
	var removed bool
	err := e.db.QueryRowContext(ctx, `SELECT ae.import_run_id, ae.logical_path, parent.deleted_at IS NOT NULL
		FROM archive_entries ae JOIN runs r ON r.id=ae.import_run_id
		JOIN tasks parent ON parent.id=r.task_id
		WHERE ae.created_task_id=? AND ae.blob_id=?`, project.taskID, project.input.blobID).Scan(&importID, &sample, &removed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, 0, nil
	}
	if err != nil || removed {
		return nil, removed, 0, err
	}
	rows, err := e.db.QueryContext(ctx, `SELECT CAST(ae.id AS CHAR), ae.logical_path,
		b.storage_key, HEX(b.sha256), b.size_bytes FROM archive_entries ae
		LEFT JOIN blobs b ON b.id=ae.blob_id AND b.state='ready' AND b.deleted_at IS NULL
		WHERE ae.import_run_id=? AND ae.status IN ('materialized','skipped')
		ORDER BY ae.ordinal`, importID)
	if err != nil {
		return nil, false, 0, err
	}
	defer rows.Close()
	inputs := []configInput{}
	used, omitted := 0, 0
	for rows.Next() {
		var id, name string
		var storageKey, digest sql.NullString
		var size sql.NullInt64
		if err := rows.Scan(&id, &name, &storageKey, &digest, &size); err != nil {
			return nil, false, 0, err
		}
		if !configMatchesBinary(name, sample) {
			continue
		}
		if len(inputs) == configCountLimit {
			omitted++
			continue
		}
		input := configInput{path: name, origin: "archive", sha: strings.ToLower(digest.String), entryID: id}
		if storageKey.Valid && size.Valid && size.Int64 <= configFileLimit && size.Int64 <= int64(configTotalLimit-used) {
			filename, err := e.blobPath(storageKey.String)
			if err == nil {
				reader, openErr := os.Open(filename)
				if openErr == nil {
					body, readErr := io.ReadAll(io.LimitReader(reader, configFileLimit+1))
					reader.Close()
					if readErr == nil && int64(len(body)) == size.Int64 && fmt.Sprintf("%x", sha256.Sum256(body)) == input.sha {
						input.data = body
						used += len(body)
					}
				}
			}
		}
		inputs = append(inputs, input)
	}
	return inputs, false, omitted, rows.Err()
}

func (e *Executor) javaArchiveConfigInputs(ctx context.Context, project checkerProject, used int) ([]configInput, int, error) {
	filename, err := e.blobPath(project.input.storageKey.String)
	if err != nil {
		return nil, 0, err
	}
	original, err := os.Open(filename)
	if err != nil {
		return nil, 0, err
	}
	defer original.Close()
	info, err := original.Stat()
	input := project.input
	if err != nil || !info.Mode().IsRegular() || !input.sizeBytes.Valid || info.Size() != input.sizeBytes.Int64 ||
		info.Size() < 4 || info.Size() > frameworks.MaxInputBytes || len(input.sha256) != sha256.Size {
		return nil, 0, errConfigInput
	}
	digest := sha256.New()
	size, err := io.Copy(digest, &contextReader{ctx: ctx, reader: io.LimitReader(original, info.Size()+1)})
	if err != nil || size != info.Size() || !bytes.Equal(digest.Sum(nil), input.sha256) {
		return nil, 0, errConfigInput
	}
	pack, err := zip.NewReader(original, info.Size())
	if err != nil {
		return nil, 0, err
	}
	format := project.input.detectedFormat.String
	inputs := []configInput{}
	seen := map[string]int{}
	omitted := 0
	for _, file := range pack.File {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if !configExtension(file.Name, "java") ||
			format == "apk" && !strings.HasPrefix(file.Name, "assets/") ||
			format == "war" && !strings.HasPrefix(file.Name, "WEB-INF/classes/") ||
			format == "ear" && strings.Contains(file.Name, "/") && !strings.HasPrefix(file.Name, "META-INF/") {
			continue
		}
		if cleaned, err := storage.CleanRelativePath(file.Name); err != nil || cleaned != file.Name || !file.Mode().IsRegular() || len(cleaned) > 1024 {
			omitted++
			continue
		}
		if original, duplicate := seen[file.Name]; duplicate {
			inputs[original].data = nil
			omitted++
			continue
		}
		if len(inputs) == configCountLimit {
			omitted++
			continue
		}
		seen[file.Name] = len(inputs)
		input := configInput{path: file.Name, origin: format}
		if file.UncompressedSize64 <= configFileLimit && file.UncompressedSize64 <= uint64(configTotalLimit-used) {
			reader, err := file.Open()
			if err == nil {
				body, readErr := io.ReadAll(io.LimitReader(reader, configFileLimit+1))
				reader.Close()
				if readErr == nil && uint64(len(body)) == file.UncompressedSize64 {
					input.data = body
					input.sha = fmt.Sprintf("%x", sha256.Sum256(body))
					used += len(body)
				}
			}
		}
		inputs = append(inputs, input)
	}
	return inputs, omitted, nil
}

func (e *Executor) checkConfiguration(ctx context.Context, project checkerProject, sources map[string]checkerSourceEvidence) ([]checkerFinding, *configurationCoverage, error) {
	if project.selection == nil || len(project.selection.Categories) == 0 {
		return nil, nil, nil
	}
	coverage := &configurationCoverage{Status: "no_input", Files: []configFileCoverage{}}
	var inputs []configInput
	if project.language == "c" {
		nativeInputs, removed, omitted, err := e.nativeConfigInputs(ctx, project)
		if err != nil {
			return nil, nil, err
		}
		inputs = nativeInputs
		coverage.Omitted = omitted
		if removed {
			coverage.Status = "unavailable"
		}
	} else {
		keys := make([]string, 0, len(sources))
		for filename := range sources {
			if strings.HasPrefix(filename, "resources/") && configExtension(filename, project.language) {
				keys = append(keys, filename)
			}
		}
		sort.Strings(keys)
		used := 0
		for _, filename := range keys {
			if len(inputs) == configCountLimit {
				coverage.Omitted++
				continue
			}
			source := sources[filename]
			input := configInput{path: filename, origin: "project", sha: source.file.SHA256}
			if source.file.SizeBytes <= configFileLimit && source.file.SizeBytes <= int64(configTotalLimit-used) {
				input.data = []byte(strings.Join(source.lines, "\n"))
				used += len(input.data)
			}
			inputs = append(inputs, input)
		}
		switch project.input.detectedFormat.String {
		case "apk", "war", "ear":
			assets, omitted, err := e.javaArchiveConfigInputs(ctx, project, used)
			if err != nil {
				coverage.Status = "unavailable"
			} else {
				remaining := configCountLimit - len(inputs)
				if len(assets) > remaining {
					omitted += len(assets) - remaining
					assets = assets[:remaining]
				}
				inputs = append(inputs, assets...)
				coverage.Omitted += omitted
			}
		}
	}
	findings := []checkerFinding{}
	for _, input := range inputs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		file := configFileCoverage{Path: input.path, SHA256: input.sha, Status: "unreadable"}
		if input.data != nil {
			documents, err := configFileDocuments(input.path, input.data)
			if err != nil {
				file.Status = "parse_error"
			} else {
				file.Status = "no_applicable_keys"
				for _, document := range documents {
					hits, applicable := configFindings(document, project.language)
					if applicable {
						file.Status = "checked"
					}
					for _, hit := range hits {
						category := project.selection.Categories[hit.rule]
						if category == "" || len(findings) == checkerFindingLimit {
							continue
						}
						var sourceID string
						if input.origin == "project" {
							sourceID = sources[input.path].file.ID
						}
						finding := checkerFinding{
							RuleID: hit.rule, Severity: hit.severity, CWE: hit.cwe,
							Path: input.path, Line: hit.line, Column: 1, Title: hit.title,
							Message: "打包配置包含该设置，请核对实际生效配置。",
							Evidence: map[string]any{"locationKind": "configuration", "configurationOrigin": input.origin,
								"configurationKey": hit.key, "configurationSha256": input.sha},
							configSource: &checkerSourceEvidence{file: storage.ManifestFile{ID: sourceID}},
						}
						if input.entryID != "" {
							finding.Evidence["archiveEntryId"] = input.entryID
						}
						if category == checkrules.SensitiveInformation {
							finding.Message = "配置文件包含固定凭据，值已脱敏。"
							finding.Evidence["redactSnippet"] = true
						}
						findings = append(findings, finding)
					}
				}
			}
		}
		coverage.Files = append(coverage.Files, file)
	}
	if len(inputs) != 0 {
		if coverage.Status == "unavailable" {
			coverage.Status = "partial"
		} else {
			coverage.Status = "no_applicable_keys"
		}
		for _, file := range coverage.Files {
			if file.Status == "unreadable" || file.Status == "parse_error" {
				coverage.Status = "partial"
				break
			}
			if file.Status == "checked" && coverage.Status != "partial" {
				coverage.Status = "checked"
			}
		}
	}
	if coverage.Omitted != 0 || len(findings) == checkerFindingLimit {
		coverage.Status = "partial"
	}
	return findings, coverage, nil
}
