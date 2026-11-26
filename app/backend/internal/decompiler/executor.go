package decompiler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"binaryscan.local/backend/internal/config"
	"binaryscan.local/backend/internal/identity"
	"binaryscan.local/backend/internal/job"
	"binaryscan.local/backend/internal/jvmarchive"
	"binaryscan.local/backend/internal/sourceindex"
	"binaryscan.local/backend/internal/storage"
	"binaryscan.local/backend/internal/worker"
)

const (
	maxProjectBytes    = 256 << 20
	maxJVMProjectBytes = 512 << 20
	maxSourceBytes     = 4 << 20
	maxToolLogBytes    = 1 << 20
)

// Mode 表示三条相互隔离的反编译工具链；它同时决定支持格式、输出语言和资源池。
type Mode string

const (
	ModeNative Mode = "native"
	ModeJVM    Mode = "jvm"
	ModePYC    Mode = "pyc"
)

// Executor 编排外部反编译器、受限输出收集、不可变源码项目发布和 fenced 数据库登记。
type Executor struct {
	mode Mode
	cfg  config.Config
	db   *sql.DB
	jobs *job.Repository
}

type subject struct {
	taskID         string
	fileID         string
	blobID         string
	blobSHA256     string
	logicalPath    string
	detectedFormat string
	storageKey     string
}

type toolResult struct {
	outputRoot        string
	toolName          string
	quality           string
	extension         string
	nativeProfilePath string
	jvmSourceMapPath  string
	jvmArchive        *jvmarchive.Scope
}

func Native(cfg config.Config, db *sql.DB, jobs *job.Repository) (worker.Executor, error) {
	return newExecutor(ModeNative, cfg, db, jobs)
}

func JVM(cfg config.Config, db *sql.DB, jobs *job.Repository) (worker.Executor, error) {
	return newExecutor(ModeJVM, cfg, db, jobs)
}

func PYC(cfg config.Config, db *sql.DB, jobs *job.Repository) (worker.Executor, error) {
	return newExecutor(ModePYC, cfg, db, jobs)
}

// newExecutor 要求工作、Blob 和项目根目录都是绝对路径，避免不同进程工作目录导致制品落点漂移。
func newExecutor(mode Mode, cfg config.Config, db *sql.DB, jobs *job.Repository) (worker.Executor, error) {
	for _, root := range []string{cfg.Worker.WorkRoot, cfg.Worker.BlobRoot, cfg.Worker.ProjectRoot} {
		if !filepath.IsAbs(root) {
			return nil, fmt.Errorf("decompiler path must be absolute: %s", root)
		}
	}
	if err := os.MkdirAll(cfg.Worker.WorkRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create decompiler work root: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.Worker.ProjectRoot, ".staging"), 0o700); err != nil {
		return nil, fmt.Errorf("create project staging root: %w", err)
	}
	return &Executor{mode: mode, cfg: cfg, db: db, jobs: jobs}, nil
}

// Execute 先在单次运行私有目录中执行外部工具，再把经过类型、数量、大小和 UTF-8 校验的源码
// 写入不可变项目。项目目录发布完成后，只有仍持有有效 fence 的 worker 才能登记 source_project、
// source_files 和完成事件，因此失去租约的旧执行不会成为数据库可见结果。
func (e *Executor) Execute(ctx context.Context, claim job.Claim) (executionErr error) {
	transcript := &toolTranscript{}
	ctx = context.WithValue(ctx, transcriptContextKey{}, transcript)
	defer func() {
		if executionErr != nil {
			noteToolDiagnostic(ctx, "Decompilation failed: "+executionErr.Error())
		}
		e.persistToolDiagnostics(ctx, claim, transcript)
	}()
	subject, err := e.loadSubject(ctx, claim.RunID)
	if err != nil {
		return err
	}
	if !e.supports(subject.detectedFormat) {
		return fmt.Errorf("%s decompiler does not support format %q", e.mode, subject.detectedFormat)
	}
	inputPath, err := e.blobPath(subject.storageKey)
	if err != nil {
		return err
	}
	workRoot, err := os.MkdirTemp(e.cfg.Worker.WorkRoot, string(e.mode)+"-"+claim.RunID+"-")
	if err != nil {
		return fmt.Errorf("create decompiler workspace: %w", err)
	}
	defer os.RemoveAll(workRoot)
	job.ReportProgress(ctx, "preparing", 0, 0, "")
	result, err := e.runTool(ctx, workRoot, inputPath, subject)
	if err != nil {
		return err
	}

	maxFiles, maxBytes := storage.MaxSourceFiles, int64(maxProjectBytes)
	if e.mode == ModeJVM {
		maxFiles, maxBytes = storage.MaxJVMSourceFiles, maxJVMProjectBytes
	}
	workspace, err := storage.NewWorkspace(filepath.Join(e.cfg.Worker.ProjectRoot, ".staging"), claim.RunID, maxBytes)
	if err != nil {
		return err
	}
	defer workspace.Cleanup()
	job.ReportProgress(ctx, "collecting", 0, 0, "files")
	partial, err := collectSources(workspace, result.outputRoot, result.extension, e.language(), maxFiles)
	if err != nil {
		return err
	}
	if partial {
		result.quality = "partial_source"
		noteToolDiagnostic(ctx, "Some generated source files exceeded output file or byte limits and were omitted")
	}
	if e.mode == ModeJVM {
		contextPath := filepath.Join(result.outputRoot, filepath.FromSlash(jvmarchive.TypeIndexPath))
		if info, statErr := os.Lstat(contextPath); statErr == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("Java type context is not a regular file")
			}
			stream, openErr := os.Open(contextPath)
			if openErr != nil {
				return openErr
			}
			writeErr := workspace.WriteJavaTypeIndex(stream)
			closeErr := stream.Close()
			if writeErr != nil {
				return writeErr
			}
			if closeErr != nil {
				return closeErr
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
	}
	fileCount, sizeBytes := workspace.Stats()
	if fileCount == 0 {
		return fmt.Errorf("%s produced no supported source files", result.toolName)
	}
	if result.jvmSourceMapPath != "" {
		if err := stageJVMSourceMap(workspace, result.jvmSourceMapPath); err != nil {
			noteToolDiagnostic(ctx, "Could not attach JVM source map: "+err.Error())
			slog.Warn("could not attach JVM source map", "run_id", claim.RunID, "error", err)
		}
	}
	if result.nativeProfilePath != "" {
		if err := stageNativeProfile(workspace, result.nativeProfilePath); err != nil {
			noteToolDiagnostic(ctx, "Could not attach native profile: "+err.Error())
			slog.Warn("could not attach native profile", "run_id", claim.RunID, "error", err)
		}
	}
	projectID, err := identity.UUID()
	if err != nil {
		return err
	}
	job.ReportProgress(ctx, "publishing", 0, int64(fileCount), "files")
	return e.jobs.WithFence(ctx, claim, func(tx *sql.Tx) error {
		// Publish files only while the job fence is locked, so task deletion
		// cannot miss a project published by a worker that has been cancelled.
		publication, err := workspace.PublishProject(e.cfg.Worker.ProjectRoot, projectID, storage.Manifest{
			RunID: claim.RunID, InputBlobID: subject.blobID, InputSHA256: subject.blobSHA256,
			InputPath: subject.logicalPath, Kind: string(e.mode), Language: e.language(), Quality: result.quality,
			ToolName: result.toolName, ToolVersion: e.cfg.Worker.ToolVersion,
			JVMArchive: result.jvmArchive,
		})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_projects
			(id, task_id, file_node_id, input_blob_id, run_id, source_kind, language, result_quality,
			 root_storage_key, manifest_sha256, file_count, size_bytes, state)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ready')
			ON DUPLICATE KEY UPDATE id = VALUES(id), result_quality = VALUES(result_quality),
			  root_storage_key = VALUES(root_storage_key), manifest_sha256 = VALUES(manifest_sha256),
			  input_blob_id = VALUES(input_blob_id), file_count = VALUES(file_count),
			  size_bytes = VALUES(size_bytes), state = 'ready', deleted_at = NULL`,
			projectID, subject.taskID, subject.fileID, subject.blobID, claim.RunID, e.mode, e.language(), result.quality,
			projectID, publication.ManifestSHA256[:], fileCount, sizeBytes); err != nil {
			return fmt.Errorf("publish source project record: %w", err)
		}
		for _, source := range publication.Manifest.Files {
			digest, err := hex.DecodeString(source.SHA256)
			if err != nil || len(digest) != 32 {
				return fmt.Errorf("invalid source digest for %s", source.Path)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO source_files
				(id, source_project_id, logical_path, language, sha256, size_bytes, line_count, state)
				VALUES (?, ?, ?, ?, ?, ?, ?, 'ready')
				ON DUPLICATE KEY UPDATE id = VALUES(id), language = VALUES(language),
				  sha256 = VALUES(sha256), size_bytes = VALUES(size_bytes),
				  line_count = VALUES(line_count), state = 'ready', deleted_at = NULL`,
				source.ID, projectID, source.Path, source.Language, digest, source.SizeBytes, source.LineCount); err != nil {
				return fmt.Errorf("publish source file %s: %w", source.Path, err)
			}
			// The published manifest is immutable. Index the exact bytes that were
			// published while the project and file rows share this transaction.
			path, err := storage.CleanRelativePath(source.Path)
			if err != nil {
				return err
			}
			body, err := os.ReadFile(filepath.Join(publication.Root, filepath.FromSlash(path)))
			if err != nil {
				return fmt.Errorf("read published source %s: %w", source.Path, err)
			}
			functions := []sourceindex.Function{}
			if source.Language != "java" || strings.HasSuffix(source.Path, ".java") {
				functions = sourceindex.Functions(source.Language, string(body))
			}
			if err := sourceindex.Store(ctx, tx, projectID, source.ID, functions); err != nil {
				return fmt.Errorf("index source %s: %w", source.Path, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE source_projects SET symbols_indexed_at = CURRENT_TIMESTAMP(6) WHERE id = ?`, projectID); err != nil {
			return fmt.Errorf("mark source index ready: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE runs
            SET result_quality = ?, tool_name = ?, tool_version = ? WHERE id = ?`,
			result.quality, result.toolName, e.cfg.Worker.ToolVersion, claim.RunID); err != nil {
			return fmt.Errorf("record decompiler runtime: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO task_events
            (task_id, event_type, message) VALUES (?, 'decompile.complete', ?)`, subject.taskID,
			fmt.Sprintf("%s 反编译完成，共 %d 个源码文件", e.mode, fileCount)); err != nil {
			return fmt.Errorf("record decompile completion: %w", err)
		}
		return nil
	})
}

// runTool 依据已由服务端识别的格式选择工具链，而不是依赖原始文件扩展名。
func (e *Executor) runTool(ctx context.Context, workRoot, inputPath string, subject subject) (toolResult, error) {
	switch e.mode {
	case ModeNative:
		return e.runGhidra(ctx, workRoot, inputPath)
	case ModeJVM:
		return e.runJVMArchive(ctx, workRoot, inputPath, subject.detectedFormat, subject.blobSHA256)
	case ModePYC:
		return e.runPYC(ctx, workRoot, inputPath)
	default:
		return toolResult{}, fmt.Errorf("unsupported decompiler mode %q", e.mode)
	}
}

func (e *Executor) runGhidra(ctx context.Context, workRoot, inputPath string) (toolResult, error) {
	projectRoot := filepath.Join(workRoot, "ghidra-project")
	outputRoot := filepath.Join(workRoot, "source")
	profilePath := filepath.Join(workRoot, storage.NativeProfilePath)
	if err := os.MkdirAll(projectRoot, 0o700); err != nil {
		return toolResult{}, err
	}
	args := []string{projectRoot, "binaryscan", "-import", inputPath,
		"-scriptPath", e.cfg.Worker.GhidraScriptRoot, "-postScript", "ExportPseudoC.java",
		outputRoot, strconvI(storage.MaxSourceFiles), strconvI64(maxProjectBytes),
		profilePath, strconvI64(storage.NativeProfileLimit), "-deleteProject"}
	job.ReportProgress(ctx, "decompiling", 0, 0, "functions")
	if err := runCommand(ctx, 90*time.Minute, workRoot, e.cfg.Worker.GhidraPath, args...); err != nil {
		return toolResult{}, err
	}
	quality := "source"
	if _, err := os.Stat(filepath.Join(outputRoot, ".binaryscan-partial")); err == nil {
		quality = "partial_source"
		noteToolDiagnostic(ctx, "Ghidra reported partial output; inspect its stdout and stderr for failed functions or output limits")
	}
	return toolResult{outputRoot: outputRoot, toolName: "ghidra", quality: quality, extension: ".c", nativeProfilePath: profilePath}, nil
}

func stageNativeProfile(workspace *storage.Workspace, path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > storage.NativeProfileLimit {
		return fmt.Errorf("native profile is not a regular file within the supported size")
	}
	stream, err := os.Open(path)
	if err != nil {
		return err
	}
	defer stream.Close()
	return workspace.WriteNativeProfile(stream)
}

// runJVM 对 APK/DEX 使用 JADX；类文件与 JVM 归档优先 Vineflower，失败时回退 CFR。
// 回退结果标记为 partial_source，向后续 checker 和报告显式传递工具降级事实。
func (e *Executor) runJVM(ctx context.Context, workRoot, inputPath, format string, libraries ...string) (toolResult, error) {
	job.ReportProgress(ctx, "starting", 0, 0, "")
	stagedInput := filepath.Join(workRoot, "input."+jvmInputExtension(format))
	if err := os.Symlink(inputPath, stagedInput); err != nil {
		return toolResult{}, fmt.Errorf("stage JVM input: %w", err)
	}
	inputPath = stagedInput
	job.ReportProgress(ctx, "decompiling", 0, 0, "classes")
	if format == "apk" || format == "dex" {
		outputRoot := filepath.Join(workRoot, "jadx")
		if err := os.MkdirAll(outputRoot, 0o700); err != nil {
			return toolResult{}, err
		}
		err := runCommand(ctx, 45*time.Minute, workRoot, e.cfg.Worker.JavaPath,
			"-Xms128m", "-Xmx3g", "-XX:+ExitOnOutOfMemoryError", "-cp", e.cfg.Worker.JADXJar,
			"jadx.cli.JadxCLI", "--output-dir", outputRoot, "--no-res", "--threads-count", "2", inputPath)
		if err != nil {
			return toolResult{}, err
		}
		return toolResult{outputRoot: outputRoot, toolName: "jadx", quality: "source", extension: ".java"}, nil
	}
	adapter := filepath.Join(filepath.Dir(e.cfg.Worker.VineflowerJar), "binaryscan-mapping.jar")
	if format == "jar" || format == "class" || format == "java-class" {
		if info, err := os.Stat(adapter); err == nil && info.Mode().IsRegular() {
			outputRoot := filepath.Join(workRoot, "vineflower-mapped")
			if err := os.MkdirAll(outputRoot, 0o700); err != nil {
				return toolResult{}, err
			}
			mapPath := filepath.Join(workRoot, storage.JVMSourceMapPath)
			err := runCommand(ctx, 45*time.Minute, workRoot, e.cfg.Worker.JavaPath,
				"-Xms128m", "-Xmx3g", "-XX:+ExitOnOutOfMemoryError", "-cp",
				e.cfg.Worker.VineflowerJar+string(os.PathListSeparator)+adapter,
				"ExportVineflowerSource", inputPath, outputRoot, mapPath, strings.Join(libraries, string(os.PathListSeparator)))
			if err == nil {
				return toolResult{outputRoot: outputRoot, toolName: "vineflower", quality: "source",
					extension: ".java", jvmSourceMapPath: mapPath}, nil
			}
			if ctx.Err() != nil {
				return toolResult{}, ctx.Err()
			}
			slog.Warn("mapped Vineflower run failed, retrying with the standard decompiler", "error", err)
			noteToolDiagnostic(ctx, "Mapped Vineflower failed; retrying standard Vineflower: "+err.Error())
		}
	}
	vineflowerOutput := filepath.Join(workRoot, "vineflower")
	if err := os.MkdirAll(vineflowerOutput, 0o700); err != nil {
		return toolResult{}, err
	}
	err := runCommand(ctx, 45*time.Minute, workRoot, e.cfg.Worker.JavaPath,
		"-Xms128m", "-Xmx3g", "-XX:+ExitOnOutOfMemoryError", "-jar", e.cfg.Worker.VineflowerJar,
		"--silent", "--folder", inputPath, vineflowerOutput)
	if err == nil {
		return toolResult{outputRoot: vineflowerOutput, toolName: "vineflower", quality: "source", extension: ".java"}, nil
	}
	cfrOutput := filepath.Join(workRoot, "cfr")
	noteToolDiagnostic(ctx, "Vineflower failed; falling back to CFR: "+err.Error())
	if mkdirErr := os.MkdirAll(cfrOutput, 0o700); mkdirErr != nil {
		return toolResult{}, mkdirErr
	}
	if cfrErr := runCommand(ctx, 45*time.Minute, workRoot, e.cfg.Worker.JavaPath,
		"-Xms128m", "-Xmx3g", "-XX:+ExitOnOutOfMemoryError", "-jar", e.cfg.Worker.CFRJar,
		inputPath, "--outputdir", cfrOutput, "--silent", "true"); cfrErr != nil {
		return toolResult{}, fmt.Errorf("vineflower failed (%v); CFR failed (%v)", err, cfrErr)
	}
	return toolResult{outputRoot: cfrOutput, toolName: "cfr", quality: "partial_source", extension: ".java"}, nil
}

func stageJVMSourceMap(workspace *storage.Workspace, path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("JVM source map is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return workspace.WriteJVMSourceMap(file)
}

func jvmInputExtension(format string) string {
	switch format {
	case "class", "java-class":
		return "class"
	case "jar", "war", "ear", "dex", "apk":
		return format
	default:
		return "bin"
	}
}

// runPYC 保留 pycdc 在非零退出前已经产生的有效文本，并把这种结果标记为 partial_source；
// 若没有任何输出则按工具失败处理，避免发布空项目。
func (e *Executor) runPYC(ctx context.Context, workRoot, inputPath string) (toolResult, error) {
	job.ReportProgress(ctx, "decompiling", 0, 1, "files")
	outputRoot := filepath.Join(workRoot, "source")
	if err := os.MkdirAll(outputRoot, 0o700); err != nil {
		return toolResult{}, err
	}
	outputPath := filepath.Join(outputRoot, "decompiled.py")
	output, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return toolResult{}, err
	}
	executionCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	command := exec.CommandContext(executionCtx, e.cfg.Worker.PYCDCPath, inputPath)
	command.Env = append(os.Environ(), "HOME="+workRoot, "TMPDIR="+workRoot)
	var stderr limitedBuffer
	stderr.limit = maxToolLogBytes
	stdoutLog, stderrLog, finishLog := toolLog(ctx, e.cfg.Worker.PYCDCPath, []string{inputPath})
	command.Stdout = io.MultiWriter(output, stdoutLog)
	command.Stderr = io.MultiWriter(&stderr, stderrLog)
	runErr := command.Run()
	finishLog(runErr)
	closeErr := output.Close()
	if closeErr != nil {
		return toolResult{}, closeErr
	}
	info, statErr := os.Stat(outputPath)
	if statErr != nil {
		return toolResult{}, statErr
	}
	quality := "source"
	if runErr != nil {
		if info.Size() == 0 {
			return toolResult{}, fmt.Errorf("pycdc failed: %w: %s", runErr, stderr.String())
		}
		quality = "partial_source"
		noteToolDiagnostic(ctx, "pycdc exited with partial output: "+runErr.Error())
	}
	job.ReportProgress(ctx, "decompiling", 1, 1, "files")
	return toolResult{outputRoot: outputRoot, toolName: "pycdc", quality: quality, extension: ".py"}, nil
}

func (e *Executor) loadSubject(ctx context.Context, runID string) (subject, error) {
	var value subject
	err := e.db.QueryRowContext(ctx, `SELECT r.task_id, f.id, b.id, HEX(b.sha256), f.logical_path, f.detected_format, b.storage_key
		FROM runs r JOIN file_nodes f ON f.id = r.subject_id AND f.task_id = r.task_id
        JOIN blobs b ON b.id = f.blob_id AND b.state = 'ready'
        WHERE r.id = ? AND r.subject_type = 'file_node' LIMIT 1`, runID).Scan(
		&value.taskID, &value.fileID, &value.blobID, &value.blobSHA256,
		&value.logicalPath, &value.detectedFormat, &value.storageKey)
	if err != nil {
		return subject{}, fmt.Errorf("load decompile subject: %w", err)
	}
	return value, nil
}

func (e *Executor) blobPath(storageKey string) (string, error) {
	cleaned, err := storage.CleanRelativePath(storageKey)
	if err != nil {
		return "", err
	}
	value := filepath.Join(e.cfg.Worker.BlobRoot, filepath.FromSlash(cleaned))
	info, err := os.Lstat(value)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("decompiler input is not a regular blob")
	}
	return value, nil
}

func (e *Executor) supports(format string) bool {
	switch e.mode {
	case ModeNative:
		return format == "pe" || format == "pe32" || format == "pe32+" ||
			format == "elf" || format == "elf32" || format == "elf64" ||
			format == "mach-o" || format == "macho-thin" || format == "macho-fat"
	case ModeJVM:
		return format == "class" || format == "java-class" || format == "jar" ||
			format == "war" || format == "ear" || format == "dex" || format == "apk"
	case ModePYC:
		return format == "pyc"
	default:
		return false
	}
}

func (e *Executor) language() string {
	switch e.mode {
	case ModeNative:
		return "c"
	case ModeJVM:
		return "java"
	case ModePYC:
		return "python"
	default:
		return ""
	}
}

// collectSources 把外部工具输出视为不可信目录树：拒绝符号链接和非普通文件，只接收目标扩展名，
// 并以文件数、单文件大小及 Workspace 总大小三层上限约束资源消耗。被上限略过时返回 partial。
func collectSources(workspace *storage.Workspace, root, extension, language string, maxFiles int) (bool, error) {
	partial := false
	count := 0
	err := filepath.WalkDir(root, func(filename string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("decompiler output contains a symbolic link")
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, filename)
		if err != nil {
			return err
		}
		logical := filepath.ToSlash(relative)
		contextFile := language == "java" && strings.HasPrefix(logical, "resources/") && jvmarchive.ResourcePath(strings.TrimPrefix(logical, "resources/"))
		if strings.ToLower(filepath.Ext(entry.Name())) != extension && !contextFile {
			return nil
		}
		if count >= maxFiles {
			partial = true
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("decompiler output is not a regular file")
		}
		limit := int64(maxSourceBytes)
		if logical == jvmarchive.TypeIndexPath {
			limit = 24 << 20
		}
		if info.Size() > limit {
			partial = true
			return nil
		}
		source, err := os.Open(filename)
		if err != nil {
			return err
		}
		writeErr := workspace.WriteFile(filepath.ToSlash(relative), language, source)
		closeErr := source.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
		count++
		return nil
	})
	return partial, err
}

// runCommand 为外部工具设置独立 HOME/TMPDIR、硬超时和有界 stderr。
// 这些约束用于隔离临时状态与控制日志/时间资源，并不替代容器或主机层面的进程沙箱。
func runCommand(ctx context.Context, timeout time.Duration, workRoot, executable string, args ...string) error {
	executionCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(executionCtx, executable, args...)
	command.Env = append(os.Environ(), "HOME="+workRoot, "TMPDIR="+workRoot)
	stdoutLog, stderrLog, finishLog := toolLog(ctx, executable, args)
	command.Stdout = io.MultiWriter(&toolProgressWriter{ctx: ctx}, stdoutLog)
	var stderr limitedBuffer
	stderr.limit = maxToolLogBytes
	command.Stderr = io.MultiWriter(&stderr, &toolProgressWriter{ctx: ctx}, stderrLog)
	err := command.Run()
	finishLog(err)
	if err != nil {
		if errors.Is(executionCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%s timed out", filepath.Base(executable))
		}
		return fmt.Errorf("%s failed: %w: %s", filepath.Base(executable), err, stderr.String())
	}
	return nil
}

// limitedBuffer 即使截断保存内容也报告已消费完整输入，防止外部进程因 stderr 管道回压而阻塞。
type limitedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *limitedBuffer) Write(value []byte) (int, error) {
	original := len(value)
	remaining := b.limit - b.buffer.Len()
	if remaining > 0 {
		if len(value) > remaining {
			value = value[:remaining]
		}
		_, _ = b.buffer.Write(value)
	}
	return original, nil
}

func (b *limitedBuffer) String() string {
	return strings.TrimSpace(b.buffer.String())
}

func strconvI(value int) string {
	return fmt.Sprintf("%d", value)
}

func strconvI64(value int64) string {
	return fmt.Sprintf("%d", value)
}
