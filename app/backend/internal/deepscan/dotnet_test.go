package deepscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestManagedDeepScanAssemblyIdentityAndReferences(t *testing.T) {
	image := peLibrary(t)
	le := binary.LittleEndian
	const dataDirectoryStart = 0x98 + 112
	le.PutUint32(image[dataDirectoryStart+14*8:], 0x1080)
	le.PutUint32(image[dataDirectoryStart+14*8+4:], 72)
	le.PutUint32(image[512+0x80:], 72)
	le.PutUint32(image[512+0x88:], 0x1100)
	metadata := clrTestMetadata(t)
	le.PutUint32(image[512+0x8c:], uint32(len(metadata)))
	if len(metadata) > 256 {
		t.Fatal("CLR fixture exceeds PE section capacity")
	}
	copy(image[512+0x100:], metadata)
	work := t.TempDir()
	filename := filepath.Join(work, "test-managed.dll")
	scan := func(b []byte) Result {
		t.Helper()
		if err := os.WriteFile(filename, b, 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := Scan(t.Context(), filename, "test-managed.dll", "pe32+", work, Limits{Bytes: 1 << 20, Files: 20, Depth: 3})
		if err != nil || len(result.Members) != 1 {
			t.Fatalf("scan: %+v, %v", result, err)
		}
		return result
	}
	result := scan(image)
	member := result.Members[0]
	expected := CLRAssemblyIdentity{Name: "Fixture.Managed", Version: "1.2.3.4", Culture: "en-US"}
	expectedRef := CLRAssemblyIdentity{Name: "Dependency.Lib", Version: "8.4.0.1", PublicKeyToken: "0102030405060708"}
	if !member.Managed || member.CLRMetadataPartial || result.Partial || member.CLRAssembly == nil ||
		*member.CLRAssembly != expected || len(member.CLRAssemblyRefs) != 1 || member.CLRAssemblyRefs[0] != expectedRef ||
		len(member.Exports) != 1 || member.Exports[0] != "testFunction" {
		t.Fatalf("CLR identity and references: %+v", member)
	}
	// Malformed CLR metadata reports its own partial state without losing native exports.
	le.PutUint32(image[512+0x8c:], maxCLRBytes+1)
	result = scan(image)
	member = result.Members[0]
	if !member.Managed || !member.CLRMetadataPartial || !result.Partial || member.Reason != "clr_metadata_incomplete" ||
		member.CLRAssembly != nil || len(member.Exports) != 1 {
		t.Fatalf("malformed CLR result: %+v", member)
	}
}

func clrTestMetadata(t *testing.T) []byte {
	t.Helper()
	le := binary.LittleEndian
	strs := []byte("\x00Fixture.Managed\x00en-US\x00Dependency.Lib\x00")
	blobs := []byte{0, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	tables := make([]byte, 24+3*4+10+22+20)
	tables[4], tables[7] = 2, 1
	le.PutUint64(tables[8:], 1<<0|1<<32|1<<35)
	for i := range 3 {
		le.PutUint32(tables[24+4*i:], 1)
	}
	assembly := tables[46:68]
	for i := range 4 {
		le.PutUint16(assembly[4+2*i:], uint16(i+1))
	}
	le.PutUint16(assembly[18:], 1)
	le.PutUint16(assembly[20:], 17)
	reference := tables[68:]
	le.PutUint16(reference[0:], 8)
	le.PutUint16(reference[2:], 4)
	le.PutUint16(reference[6:], 1)
	le.PutUint16(reference[12:], 1)
	le.PutUint16(reference[14:], 23)

	var root bytes.Buffer
	appendValue(t, &root, uint32(0x424a5342))
	appendValue(t, &root, uint16(1))
	appendValue(t, &root, uint16(1))
	appendValue(t, &root, uint32(0))
	appendValue(t, &root, uint32(12))
	root.WriteString("v4.0.30319\x00\x00")
	appendValue(t, &root, uint16(0))
	appendValue(t, &root, uint16(3))
	offset := uint32(32 + 12 + 20 + 16)
	for _, stream := range []struct {
		name string
		body []byte
	}{
		{"#~\x00\x00", tables},
		{"#Strings\x00\x00\x00\x00", strs},
		{"#Blob\x00\x00\x00", blobs},
	} {
		appendValue(t, &root, offset)
		appendValue(t, &root, uint32(len(stream.body)))
		root.WriteString(stream.name)
		offset += uint32(len(stream.body))
	}
	root.Write(tables)
	root.Write(strs)
	root.Write(blobs)
	return root.Bytes()
}

func TestManagedDeepScanReferenceAssembly(t *testing.T) {
	filename := os.Getenv("BINARYSCAN_TEST_CLR_DLL")
	if filename == "" {
		t.Skip("set BINARYSCAN_TEST_CLR_DLL to a portable PE System.Console.dll from the .NET reference pack")
	}
	result, err := Scan(context.Background(), filename, "System.Console.dll", "pe", t.TempDir(), Limits{Bytes: 1 << 20, Files: 20, Depth: 3})
	if err != nil || len(result.Members) != 1 {
		t.Fatalf("scan reference assembly: %+v, %v", result, err)
	}
	member := result.Members[0]
	if member.CLRAssembly == nil || member.CLRAssembly.Name != "System.Console" || member.CLRAssembly.Version == "" ||
		member.CLRAssembly.PublicKeyToken == "" || member.CLRMetadataPartial {
		t.Fatalf("reference assembly identity: %+v", member)
	}
	for _, reference := range member.CLRAssemblyRefs {
		if reference.Name == "System.Runtime" && reference.Version != "" && reference.PublicKeyToken != "" {
			t.Logf("read %s %s (%d CLR references) and %s %s",
				member.CLRAssembly.Name, member.CLRAssembly.Version, len(member.CLRAssemblyRefs), reference.Name, reference.Version)
			return
		}
	}
	t.Fatalf("missing System.Runtime reference: %+v", member.CLRAssemblyRefs)
}
