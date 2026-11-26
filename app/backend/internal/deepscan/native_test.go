package deepscan

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestDeepScanNativeExportsAndDependencyIdentity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, format, nativeType, library string
		image                             []byte
	}{
		{name: "test.dll", format: "pe32+", nativeType: "dll", image: peLibrary(t)},
		{name: "test.so", format: "elf64", nativeType: "shared-object", library: "libc.so.6", image: elfLibrary(t)},
	} {
		t.Run(tc.format, func(t *testing.T) {
			work := t.TempDir()
			filename := filepath.Join(work, tc.name)
			if err := os.WriteFile(filename, tc.image, 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := Scan(t.Context(), filename, tc.name, tc.format, work, Limits{Bytes: 1 << 20, Files: 20, Depth: 3})
			if err != nil || len(result.Members) != 1 {
				t.Fatalf("native result = %+v, %v", result, err)
			}
			member := result.Members[0]
			if member.Status != "scanned" || member.NativeType != tc.nativeType || len(member.Exports) != 1 || member.Exports[0] != "testFunction" {
				t.Fatalf("native member = %+v", member)
			}
			if tc.library != "" && (len(member.Dependencies) != 1 || member.Dependencies[0] != tc.library || member.Soname != "example.so") {
				t.Fatalf("native linked libraries = %+v", member)
			}
			if len(result.Components) != 0 || result.ComponentsComplete {
				t.Fatalf("import references are not packaged coordinates: %+v", result)
			}
		})
	}
}

func peLibrary(t *testing.T) []byte {
	t.Helper()
	output := make([]byte, 1024)
	le := binary.LittleEndian
	copy(output, "MZ")
	le.PutUint32(output[0x3c:], 0x80)
	copy(output[0x80:], "PE\x00\x00")
	optional := pe.OptionalHeader64{Magic: 0x20b, NumberOfRvaAndSizes: 16}
	optional.DataDirectory[0] = pe.DataDirectory{VirtualAddress: 0x1000, Size: 100}
	var headers bytes.Buffer
	appendValue(t, &headers, pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1,
		SizeOfOptionalHeader: uint16(binary.Size(optional)), Characteristics: pe.IMAGE_FILE_DLL | pe.IMAGE_FILE_EXECUTABLE_IMAGE})
	appendValue(t, &headers, optional)
	section := pe.SectionHeader32{VirtualSize: 512, VirtualAddress: 0x1000, SizeOfRawData: 512, PointerToRawData: 512}
	copy(section.Name[:], ".edata")
	appendValue(t, &headers, section)
	copy(output[0x84:], headers.Bytes())
	le.PutUint32(output[512+24:], 1)
	le.PutUint32(output[512+32:], 0x1040)
	le.PutUint32(output[512+64:], 0x1048)
	copy(output[512+72:], "testFunction\x00")
	return output
}

func elfLibrary(t *testing.T) []byte {
	t.Helper()
	const sectionStart = 0x100
	const namesStart = 0x240
	const dynamicStrings = 0x280
	const dynamicTable = 0x2c0
	const symbolTable = 0x300
	var header elf.Header64
	copy(header.Ident[:], "\x7fELF\x02\x01\x01")
	header.Type, header.Machine, header.Version = uint16(elf.ET_DYN), uint16(elf.EM_X86_64), 1
	header.Ehsize, header.Shentsize, header.Shnum, header.Shstrndx, header.Shoff = 64, 64, 5, 1, sectionStart
	var headers bytes.Buffer
	appendValue(t, &headers, header)
	output := make([]byte, 1024)
	copy(output, headers.Bytes())
	names := []byte("\x00.shstrtab\x00.dynstr\x00.dynamic\x00.dynsym\x00")
	strings := []byte("\x00libc.so.6\x00example.so\x00testFunction\x00")
	copy(output[namesStart:], names)
	copy(output[dynamicStrings:], strings)
	headers.Reset()
	for _, section := range []elf.Section64{
		{},
		{Name: 1, Type: uint32(elf.SHT_STRTAB), Off: namesStart, Size: uint64(len(names)), Addralign: 1},
		{Name: 11, Type: uint32(elf.SHT_STRTAB), Off: dynamicStrings, Size: uint64(len(strings)), Addralign: 1},
		{Name: 19, Type: uint32(elf.SHT_DYNAMIC), Off: dynamicTable, Size: 48, Link: 2, Addralign: 8, Entsize: 16},
		{Name: 28, Type: uint32(elf.SHT_DYNSYM), Off: symbolTable, Size: 48, Link: 2, Addralign: 8, Entsize: 24},
	} {
		appendValue(t, &headers, section)
	}
	copy(output[sectionStart:], headers.Bytes())
	headers.Reset()
	for _, dyn := range []elf.Dyn64{{Tag: int64(elf.DT_NEEDED), Val: 1}, {Tag: int64(elf.DT_SONAME), Val: 11}, {}} {
		appendValue(t, &headers, dyn)
	}
	copy(output[dynamicTable:], headers.Bytes())
	headers.Reset()
	appendValue(t, &headers, elf.Sym64{Name: 22, Info: 0x12, Shndx: 4})
	copy(output[symbolTable+24:], headers.Bytes())
	return output
}

func appendValue(t *testing.T, out *bytes.Buffer, value any) {
	t.Helper()
	if err := binary.Write(out, binary.LittleEndian, value); err != nil {
		t.Fatal(err)
	}
}
