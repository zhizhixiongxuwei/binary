package comparison

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const idaSnippet = `.text:00401000 process proc near
.text:00401000 55 push rbp
.text:00401001 48 89 E5 mov rbp, rsp
.text:00401004 85 FF test edi, edi
.text:00401006 74 02 jz loc_40100A
.text:00401008 31 C0 xor eax, eax
.text:0040100A C3 retn
.text:0040100B process endp`

const ghidraSnippet = `FUN_00902000
00902000 55 PUSH RBP
00902001 48 89 e5 MOV RBP,RSP
00902004 85 ff TEST EDI,EDI
00902006 74 02 JE LAB_0090200a
00902008 31 c0 XOR EAX,EAX
0090200a c3 RET`

const testNativeProfile = `{"type":"header","version":"native-profile-v1","languageId":"x86:LE:64:default","compilerSpecId":"gcc","imageBase":"00400000"}
{"type":"function","name":"remote","entry":"00402000","blocks":[{"start":"00402000","successors":[],"instructions":[{"address":"00402000","mnemonic":"PUSH","length":1},{"address":"00402001","mnemonic":"MOV","length":3},{"address":"00402004","mnemonic":"TEST","length":2},{"address":"00402006","mnemonic":"JE","length":2},{"address":"00402008","mnemonic":"XOR","length":2},{"address":"0040200a","mnemonic":"RET","length":1}]}],"partial":false}
{"type":"summary","functionCount":1,"partial":false,"diagnostics":[]}
`

func TestCrossToolCodeComparisons(t *testing.T) {
	source, err := ParseCodeImport("ida", "text", "amd64", idaSnippet)
	if err != nil {
		t.Fatal(err)
	}
	target, err := ParseCodeImport("ghidra", "text", "x86:LE:64:default", ghidraSnippet)
	if err != nil {
		t.Fatal(err)
	}
	first, err := CompareCode(t.Context(), source, target)
	if err != nil || first.MatchedWindows != 4 || first.SourceCoverage != 1 || first.TargetCoverage != 1 ||
		len(first.Matches) != 1 || first.Matches[0].SourceName != "process" || first.Matches[0].TargetName != "FUN_00902000" {
		t.Fatalf("result: %+v, %v", first, err)
	}
	profile, err := ParseCodeImport("ghidra", "profile", "", testNativeProfile)
	if err != nil {
		t.Fatal(err)
	}
	second, err := CompareCode(t.Context(), source, profile)
	if err != nil || second.SourceCoverage != 1 || second.Matches[0].TargetEntry != "00402000" {
		t.Fatalf("result: %+v, %v", second, err)
	}
	window, err := ParseCodeImport("ghidra", "text", "x64", "MOV RBP,RSP\nTEST EDI,EDI\nJE near\nXOR EAX,EAX")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := CompareCode(t.Context(), window, profile)
	if err != nil || fragment.SourceCoverage != 1 || fragment.TargetCoverage != 0.5 {
		t.Fatalf("fragment result: %+v, %v", fragment, err)
	}
}

func TestCodeComparisonRejectsIncomparableInputs(t *testing.T) {
	tests := []struct{ tool, format, arch, content string }{
		{"other", "text", "", idaSnippet},
		{"ida", "profile", "", strings.Split(testNativeProfile, "\n")[0]},
		{"ida", "text", "", "ordinary text\nwithout any\nassembly instructions"},
	}
	for _, tt := range tests {
		if _, err := ParseCodeImport(tt.tool, tt.format, tt.arch, tt.content); err == nil {
			t.Fatalf("accepted invalid %s input: %q", tt.format, tt.content)
		}
	}
	x86, _ := ParseCodeImport("ida", "text", "x64", idaSnippet)
	arm, _ := ParseCodeImport("ghidra", "text", "AARCH64:LE:64:v8A", "STR x1,[x0]\nLDR x1,[x0]\nRET")
	if _, err := CompareCode(t.Context(), x86, arm); !errors.Is(err, ErrCodeArchitecture) {
		t.Fatalf("architecture mismatch: %v", err)
	}
}

func TestBaselineProfileCanBeReused(t *testing.T) {
	binary := bytes.Repeat([]byte{42, 17, 99}, 200000)
	profile, err := BuildByteProfile(t.Context(), bytes.NewReader(binary))
	if err != nil {
		t.Fatal(err)
	}
	first, err := profile.Compare(t.Context(), bytes.NewReader(binary))
	if err != nil || !first.Identical || first.SourceCoverage != 1 {
		t.Fatalf("first reuse: %+v, %v", first, err)
	}
	second, err := profile.Compare(t.Context(), bytes.NewReader(binary))
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("baseline mutated between candidates: %+v, %v", second, err)
	}
}
