package extract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func walkLZOP(ctx context.Context, filename, sourceName string, visit Visitor) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "lzop", "-dc", "--", filename)
	name := strippedCompressionName(sourceName, ".lzo")
	if strings.EqualFold(filepath.Ext(name), ".lzop") {
		name = strippedCompressionName(name, ".lzop")
	}
	return streamCommand(command, func(reader io.Reader) error {
		return call(ctx, visit, Entry{Ordinal: 1, Name: name, Size: -1, Regular: true}, reader)
	})
}

func walkToolArchive(ctx context.Context, filename string, maxEntries int, visit Visitor) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "7z", "l", "-slt", "-ba", "-sccUTF-8", "-p-", "--", filename)
	var entries []Entry
	err := streamCommand(command, func(reader io.Reader) error {
		var err error
		entries, err = toolArchiveEntries(reader, maxEntries)
		return err
	})
	if err != nil {
		return fmt.Errorf("list archive members: %w", err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Only one exact, previously listed path is sent to stdout. The tool
		// never receives an extraction destination or executes package scripts.
		command := exec.CommandContext(ctx, "7z", "x", "-so", "-spd", "-y", "-p-", "--", filename, entry.Name)
		if err := streamCommand(command, func(reader io.Reader) error { return call(ctx, visit, entry, reader) }); err != nil {
			return fmt.Errorf("read archive member: %w", err)
		}
	}
	return nil
}

func streamCommand(command *exec.Cmd, visit func(io.Reader) error) error {
	command.WaitDelay = 5 * time.Second
	stream, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	defer stream.Close()
	if err := command.Start(); err != nil {
		return err
	}
	if err := visit(stream); err != nil {
		_ = command.Process.Kill()
		_ = command.Wait()
		return err
	}
	return command.Wait()
}

func toolArchiveEntries(input io.Reader, maxEntries int) ([]Entry, error) {
	limit := &io.LimitedReader{R: input, N: 8 << 20}
	reader := bufio.NewScanner(limit)
	reader.Buffer(make([]byte, 4096), 32<<10)
	entries := []Entry{}
	seen := make(map[string]bool)
	name := ""
	size := int64(-1)
	regular := true
	add := func() error {
		if name == "" {
			return nil
		}
		if !regular {
			name, size, regular = "", -1, true
			return nil
		}
		if len(entries) >= maxEntries || seen[name] || !utf8.ValidString(name) || len(name) > 1024 ||
			name[0] == '@' || size < 0 || strings.ContainsRune(name, '\\') || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return errors.New("archive member count, name, or uniqueness limit")
		}
		seen[name] = true
		entries = append(entries, Entry{Ordinal: len(entries) + 1, Name: name, Size: size, Regular: regular})
		name, size, regular = "", -1, true
		return nil
	}
	for reader.Scan() {
		line := reader.Text()
		if line == "" {
			if err := add(); err != nil {
				return nil, err
			}
			continue
		}
		key, value, ok := strings.Cut(line, " = ")
		if !ok {
			return nil, errors.New("unexpected archive listing record")
		}
		switch key {
		case "Path":
			if name != "" {
				return nil, errors.New("duplicate archive member path field")
			}
			name = value
		case "Size":
			if value == "" {
				continue
			}
			var err error
			size, err = strconv.ParseInt(value, 10, 64)
			if err != nil || size < 0 {
				return nil, errors.New("invalid archive member size")
			}
		case "Folder":
			regular = regular && value != "+"
		case "Attributes":
			regular = regular && !strings.HasPrefix(value, "D") && !strings.Contains(value, " lrwx")
		case "Mode":
			regular = regular && !strings.HasPrefix(value, "d") && !strings.HasPrefix(value, "l")
		case "Symbolic Link", "Hard Link":
			regular = false
		case "Encrypted":
			if value == "+" {
				return nil, errors.New("encrypted archive member needs a password")
			}
		}
	}
	if err := reader.Err(); err != nil {
		return nil, err
	}
	if limit.N <= 0 {
		return nil, errors.New("archive listing byte limit exceeded")
	}
	if err := add(); err != nil {
		return nil, err
	}
	return entries, nil
}
