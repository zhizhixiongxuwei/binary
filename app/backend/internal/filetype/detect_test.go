package filetype

import (
	"archive/tar"
	"archive/zip"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectCanonicalFormats(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		body     []byte
		format   string
		category Category
	}{
		{name: "ELF64", filename: "demo", body: []byte{0x7f, 'E', 'L', 'F', 2}, format: "elf64", category: CategoryBinary},
		{name: "class", filename: "Demo.class", body: []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61}, format: "java-class", category: CategoryBinary},
		{name: "Mach-O", filename: "demo", body: []byte{0xcf, 0xfa, 0xed, 0xfe}, format: "macho-thin", category: CategoryBinary},
		{name: "DEX", filename: "classes.dex", body: []byte("dex\n035\x00"), format: "dex", category: CategoryBinary},
		{name: "PYC", filename: "demo.pyc", body: append([]byte{0xcb, 0x0d, '\r', '\n'}, make([]byte, 12)...), format: "pyc", category: CategoryBinary},
		{name: "7Z", filename: "demo.7z", body: []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}, format: "7z", category: CategoryArchive},
		{name: "RAR5", filename: "demo.rar", body: []byte("Rar!\x1a\x07\x01\x00"), format: "rar", category: CategoryArchive},
		{name: "GZIP", filename: "demo.gz", body: []byte{0x1f, 0x8b}, format: "gzip", category: CategoryArchive},
		{name: "XZ", filename: "demo.xz", body: []byte{0xfd, '7', 'z', 'X', 'Z', 0}, format: "xz", category: CategoryArchive},
		{name: "RPM", filename: "demo.rpm", body: []byte{0xed, 0xab, 0xee, 0xdb}, format: "rpm", category: CategoryArchive},
		{name: "ISO 9660", filename: "demo.img", body: iso9660Body(), format: "iso9660", category: CategoryArchive},
		{name: "EXT4 image", filename: "rootfs.ext4", body: ext4Body(), format: "ext4", category: CategoryContainer},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input")
			if err := os.WriteFile(path, test.body, 0o600); err != nil {
				t.Fatal(err)
			}
			actual, err := Detect(path, test.filename)
			if err != nil {
				t.Fatal(err)
			}
			if actual.Format != test.format || actual.Category != test.category {
				t.Fatalf("Detect() = %#v, want %s/%s", actual, test.category, test.format)
			}
		})
	}
}

func ext4Body() []byte {
	body := make([]byte, 2*1024)
	binary.LittleEndian.PutUint16(body[1024+0x38:], 0xef53)
	return body
}

func iso9660Body() []byte {
	body := make([]byte, 40*1024)
	offset := 16 * 2048
	body[offset] = 1
	copy(body[offset+1:], "CD001")
	body[offset+6] = 1
	return body
}

func TestDetectPEAndZipApplications(t *testing.T) {
	t.Run("PE signature", func(t *testing.T) {
		body := make([]byte, 256)
		copy(body, "MZ")
		binary.LittleEndian.PutUint32(body[0x3c:0x40], 0x80)
		copy(body[0x80:], []byte{'P', 'E', 0, 0})
		assertDetected(t, "demo.exe", body, "pe32", CategoryBinary)
	})
	t.Run("JAR contents", func(t *testing.T) {
		assertDetected(t, "renamed.bin", zipBody(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"}), "jar", CategoryBinary)
	})
	t.Run("APK contents", func(t *testing.T) {
		assertDetected(t, "renamed.bin", zipBody(t, map[string]string{"AndroidManifest.xml": "manifest", "classes.dex": "dex\n035\x00"}), "apk", CategoryBinary)
	})
	t.Run("ordinary ZIP", func(t *testing.T) {
		assertDetected(t, "demo.zip", zipBody(t, map[string]string{"Fixture.class": "class candidate"}), "zip", CategoryArchive)
	})
	t.Run("JAR extension with classes", func(t *testing.T) {
		assertDetected(t, "demo.jar", zipBody(t, map[string]string{"Fixture.class": "class candidate"}), "jar", CategoryBinary)
	})
	t.Run("WAR descriptor takes priority over manifest", func(t *testing.T) {
		assertDetected(t, "renamed.jar", zipBody(t, map[string]string{
			"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
			"WEB-INF/web.xml":      "<web-app/>",
		}), "war", CategoryBinary)
	})
	t.Run("WAR library without descriptor", func(t *testing.T) {
		assertDetected(t, "renamed", zipBody(t, map[string]string{"WEB-INF/lib/sample.jar": "nested archive"}), "war", CategoryBinary)
	})
	t.Run("WAR class without descriptor", func(t *testing.T) {
		assertDetected(t, "renamed", zipBody(t, map[string]string{"WEB-INF/classes/example/Servlet.class": "class candidate"}), "war", CategoryBinary)
	})
	t.Run("WAR empty web directory", func(t *testing.T) {
		assertDetected(t, "renamed", zipBody(t, map[string]string{"WEB-INF/": "", "index.html": "header"}), "war", CategoryBinary)
	})
	t.Run("nested WEB-INF and extension are insufficient", func(t *testing.T) {
		assertDetected(t, "demo.war", zipBody(t, map[string]string{"fixtures/WEB-INF/web.xml": "<web-app/>"}), "zip", CategoryArchive)
	})
}

func TestDetectIntelHEX(t *testing.T) {
	t.Parallel()
	const eof = ":00000001FF"
	t.Run("extended linear address and lowercase CRLF", func(t *testing.T) {
		assertDetected(t, "extensionless", []byte(":020000040010ea\r\n:020010001234a8\r\n:0400000500100010d7\r\n"+eof), "intel-hex", CategoryBinary)
	})
	t.Run("extended segment address and maximum first record", func(t *testing.T) {
		assertDetected(t, "renamed.bin", []byte("\xef\xbb\xbf:FF000000"+strings.Repeat("00", 255)+"01\r\n:020000021234B6\r\n:04000003123400565D\r\n"+eof+"\r\n"), "intel-hex", CategoryBinary)
	})
	t.Run("extended linear data can wrap at the 32-bit boundary", func(t *testing.T) {
		assertDetected(t, "boundary.hex", []byte(":02000004FFFFFC\n:02FFFF001234BA\n"+eof), "intel-hex", CategoryBinary)
	})
	t.Run("reads beyond the initial detection window", func(t *testing.T) {
		body := strings.Repeat(":020010001234A8\n", 3000) + eof
		assertDetected(t, "large.hex", []byte(body), "intel-hex", CategoryBinary)
	})
	t.Run("text filename and colon do not identify Intel HEX", func(t *testing.T) {
		assertDetected(t, "notes.hex", []byte(": abcdef12\n"), "unknown", "")
	})
	for name, fixture := range map[string]struct{ body, message string }{
		"checksum":        {":020010001234A0\n" + eof, "checksum"},
		"truncated":       {":0200100012A8\n" + eof, "byte count"},
		"invalid hex":     {":02001000123ZA8\n" + eof, "hexadecimal"},
		"reserved offset": {":020001040010E9\n" + eof, "zero offset"},
		"control length":  {":0100000410EB\n" + eof, "data length"},
		"unknown type":    {":00000006FA\n" + eof, "unknown record type"},
		"missing EOF":     {strings.Repeat(":020010001234A8\n", 3000), "is missing"},
		"duplicate EOF":   {eof + "\n" + eof, "after end-of-file"},
		"oversize record": {":FF000000" + strings.Repeat("00", 512) + "\n" + eof, "read Intel HEX records"},
	} {
		t.Run(name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "input")
			if err := os.WriteFile(filename, []byte(fixture.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Detect(filename, "renamed"); !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), fixture.message) {
				t.Fatalf("Detect() error = %v, want invalid input with %q", err, fixture.message)
			}
		})
	}
}

func TestDetectContainerTAR(t *testing.T) {
	body := tarBody(t, map[string]string{
		"manifest.json": `[{"Config":"config.json","Layers":["layer.tar"]}]`,
		"config.json":   `{}`,
		"layer.tar":     "layer",
	})
	assertDetected(t, "image.img", body, "docker-tar", CategoryContainer)
}

func TestAnalysisModeCapabilities(t *testing.T) {
	t.Parallel()
	tests := []struct {
		format string
		mode   AnalysisMode
		want   bool
	}{
		{format: "pe32", mode: AnalysisModeBinary, want: true},
		{format: "intel-hex", mode: AnalysisModeBinary, want: true},
		{format: "intel-hex", mode: AnalysisModeArchive, want: false},
		{format: "jar", mode: AnalysisModeArchive, want: true},
		{format: "war", mode: AnalysisModeArchive, want: true},
		{format: "apk", mode: AnalysisModeArchive, want: true},
		{format: "iso9660", mode: AnalysisModeArchive, want: true},
		{format: "iso9660", mode: AnalysisModeContainer, want: false},
		{format: "ext4", mode: AnalysisModeArchive, want: true},
		{format: "ext4", mode: AnalysisModeContainer, want: false},
		{format: "docker-tar", mode: AnalysisModeArchive, want: true},
		{format: "docker-tar", mode: AnalysisModeContainer, want: true},
		{format: "oci-tar", mode: AnalysisModeContainer, want: true},
	}
	for _, test := range tests {
		if actual := SupportsAnalysisMode(test.format, test.mode); actual != test.want {
			t.Errorf("SupportsAnalysisMode(%q, %q) = %v, want %v", test.format, test.mode, actual, test.want)
		}
	}

	for format, want := range map[string]string{
		"jar": "zip", "apk": "zip", "docker-tar": "tar", "oci-tar": "tar", "iso9660": "iso9660", "ext4": "ext4",
	} {
		actual, ok := ArchiveFormat(format)
		if !ok || actual != want {
			t.Errorf("ArchiveFormat(%q) = %q, %v, want %q, true", format, actual, ok, want)
		}
	}
}

func TestDetectClassifiesMalformedInputSeparatelyFromStorageFailure(t *testing.T) {
	t.Parallel()

	malformed := filepath.Join(t.TempDir(), "malformed.zip")
	if err := os.WriteFile(malformed, []byte{'P', 'K', 3, 4, 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Detect(malformed, "malformed.zip"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("malformed ZIP error = %v, want ErrInvalidInput", err)
	}

	if _, err := Detect(filepath.Join(t.TempDir(), "missing"), "missing.zip"); err == nil || errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing-file error = %v, want operational error", err)
	}
}

func TestDetectWithRawUsesOptInOnlyForUnrecognizedContent(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, body, format string
		allowRaw, invalid  bool
	}{
		{name: "default", body: "binary\x00bytes", format: "unknown"},
		{name: "raw", body: "binary\x00bytes", allowRaw: true, format: FormatRaw},
		{name: "ELF", body: "\x7fELF\x02", allowRaw: true, format: "elf64"},
		{name: "invalid ZIP", body: "PK\x03\x04broken", allowRaw: true, invalid: true},
		{name: "invalid HEX", body: ":00000001F0\n", allowRaw: true, invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "input")
			if err := os.WriteFile(filename, []byte(test.body), 0o600); err != nil {
				t.Fatal(err)
			}
			actual, err := DetectWithRaw(filename, "original.bin", test.allowRaw)
			if test.invalid {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("DetectWithRaw() error = %v, want invalid input", err)
				}
			} else if err != nil || actual.Format != test.format {
				t.Fatalf("DetectWithRaw() = %+v, %v, want format %q", actual, err, test.format)
			}
		})
	}
}

func assertDetected(t *testing.T, name string, body []byte, format string, category Category) {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(filename, body, 0o600); err != nil {
		t.Fatal(err)
	}
	actual, err := Detect(filename, name)
	if err != nil {
		t.Fatal(err)
	}
	if actual.Format != format || actual.Category != category {
		t.Fatalf("Detect() = %#v, want %s/%s", actual, category, format)
	}
}

func zipBody(t *testing.T, members map[string]string) []byte {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "sample.zip")
	file, err := os.Create(filename)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	for name, body := range members {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func tarBody(t *testing.T, members map[string]string) []byte {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "sample.tar")
	file, err := os.Create(filename)
	if err != nil {
		t.Fatal(err)
	}
	writer := tar.NewWriter(file)
	for name, body := range members {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	return body
}
