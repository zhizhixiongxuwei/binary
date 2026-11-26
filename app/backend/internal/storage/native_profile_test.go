package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const nativeProfileTestHeader = `{"type":"header","version":"native-profile-v1","languageId":"x86:LE:64:default","compilerSpecId":"gcc","imageBase":"00100000"}` + "\n"
const nativeProfileTestFunction = `{"type":"function","entry":"00101000","name":"example","blocks":[{"start":"00101000","successors":["00101010"],"instructions":[{"address":"00101000","mnemonic":"JNZ","length":2}]},{"start":"00101010","successors":[],"instructions":[{"address":"00101010","mnemonic":"RET","length":1}]}],"partial":false}` + "\n"
const nativeProfileTestSummary = `{"type":"summary","functionCount":1,"partial":false,"diagnostics":[]}` + "\n"

func TestNativeProfileIsPublishedSeparatelyAndBoundToManifest(t *testing.T) {
	root := t.TempDir()
	workspace, err := NewWorkspace(filepath.Join(root, "staging"), "run-1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = workspace.Cleanup() })
	if err := workspace.WriteFile("00000_00101000.c", "c", strings.NewReader("void example() {}\n")); err != nil {
		t.Fatal(err)
	}
	if err := workspace.WriteFile(NativeProfilePath, "c", strings.NewReader("data")); err == nil {
		t.Fatal("native profile path must be reserved")
	}
	if err := workspace.WriteNativeProfile(strings.NewReader(nativeProfileTestHeader + nativeProfileTestFunction + nativeProfileTestSummary)); err != nil {
		t.Fatal(err)
	}
	publication, err := workspace.PublishProject(root, "project-1", Manifest{
		RunID: "run-1", Kind: "native", Language: "c", ToolName: "ghidra",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(publication.Root, 0o700) })
	if publication.Manifest.NativeProfile == nil || len(publication.Manifest.Files) != 1 {
		t.Fatalf("expected separate metadata for the sidecar: %+v", publication.Manifest)
	}
	profile, err := ReadNativeProfile(publication.Root, publication.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Partial || len(profile.Functions) != 1 || profile.Functions[0].Blocks[0].Successors[0] != "00101010" ||
		profile.Functions[0].Blocks[1].Instructions[0].Mnemonic != "RET" {
		t.Fatalf("unexpected native profile: %+v", profile)
	}
	publication.Manifest.NativeProfile.SHA256 = strings.Repeat("0", 64)
	if _, err := ReadNativeProfile(publication.Root, publication.Manifest); err == nil {
		t.Fatal("mismatched native profile digest must be rejected")
	}
}

func TestNativeProfileDistinguishesPartialFromTruncatedOutput(t *testing.T) {
	for name, body := range map[string]string{
		"no footer":       nativeProfileTestFunction,
		"duplicate entry": nativeProfileTestFunction + nativeProfileTestFunction + nativeProfileTestSummary,
		"trailing row":    nativeProfileTestFunction + nativeProfileTestSummary + nativeProfileTestFunction,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseNativeProfile([]byte(nativeProfileTestHeader + body)); err == nil {
				t.Fatal("invalid native profile accepted")
			}
		})
	}
	const limited = `{"type":"summary","functionCount":0,"partial":true,"diagnostics":["output_limit"]}` + "\n"
	profile, err := ParseNativeProfile([]byte(nativeProfileTestHeader + limited))
	if err != nil || !profile.Partial || len(profile.Functions) != 0 || profile.Diagnostics[0] != "output_limit" {
		t.Fatalf("unexpected size-limited profile: %+v, %v", profile, err)
	}
}
