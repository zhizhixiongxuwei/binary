package deepscan

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNestedWARPreservesLibraryAndAdvisoryEvidence(t *testing.T) {
	t.Parallel()
	jar := zipFixture(t, map[string][]byte{
		"META-INF/MANIFEST.MF":                          []byte("Manifest-Version: 1.0\n"),
		"META-INF/maven/org.example/lib/pom.properties": []byte("groupId=org.example\nartifactId=lib\nversion=1.1\n"),
		"META-INF/maven/org.example/lib/pom.xml":        []byte("<project><licenses><license><name>Apache License, Version 2.0</name></license></licenses></project>"),
	})
	war := zipFixture(t, map[string][]byte{"WEB-INF/lib/inner.jar": jar})
	work := t.TempDir()
	filename := filepath.Join(work, "app.war")
	if err := os.WriteFile(filename, war, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Scan(context.Background(), filename, "app.war", "war", work, Limits{Bytes: 1 << 20, Files: 50, Depth: 5})
	if err != nil || len(result.Components) != 1 {
		t.Fatalf("deep scan = %+v, %v", result, err)
	}
	item := result.Components[0]
	if item.Path != "app.war!/WEB-INF/lib/inner.jar" || item.PURL != "pkg:maven/org.example/lib@1.1" ||
		len(item.Licenses) != 1 || item.Licenses[0] != "Apache-2.0" || !item.LicensesComplete || item.VulnerabilitiesComplete {
		t.Fatalf("component = %+v", item)
	}
	var sbom bytes.Buffer
	if err := result.WriteSBOM(&sbom); err != nil || !strings.Contains(sbom.String(), item.PURL) {
		t.Fatalf("SBOM = %s, %v", sbom.String(), err)
	}
	advisories := `{"Results":[{"Type":"jar","Packages":[{"Name":"org.example:lib","Version":"1.1","Identifier":{"PURL":"pkg:maven/org.example/lib@1.1"}}],"Vulnerabilities":[{"PkgName":"org.example:lib","InstalledVersion":"1.1","PkgIdentifier":{"PURL":"pkg:maven/org.example/lib@1.1"},"VulnerabilityID":"CVE-2026-1234","Severity":"HIGH","FixedVersion":"1.2"}]}]}`
	if err := result.ApplyAdvisories(strings.NewReader(advisories)); err != nil {
		t.Fatal(err)
	}
	item = result.Components[0]
	if !item.VulnerabilitiesComplete || len(item.Vulnerabilities) != 1 || item.Vulnerabilities[0].FixedVersion != "1.2" {
		t.Fatalf("advisory evidence = %+v", item)
	}
	limited, err := Scan(context.Background(), filename, "app.war", "war", work, Limits{Bytes: 1, Files: 2, Depth: 1})
	if err != nil || !limited.Partial || limited.ComponentsComplete {
		t.Fatalf("budget result = %+v, %v", limited, err)
	}
}

func zipFixture(t *testing.T, members map[string][]byte) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for name, data := range members {
		member, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := member.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestLicenseFileAttachesOnlyToUnambiguousMavenComponent(t *testing.T) {
	t.Parallel()
	members := map[string][]byte{
		"META-INF/MANIFEST.MF":                          []byte("Manifest-Version: 1.0\n"),
		"META-INF/maven/org.example/lib/pom.properties": []byte("groupId=org.example\nartifactId=lib\nversion=1.1\n"),
		"META-INF/LICENSE":                              []byte("SPDX-License-Identifier: MIT\n"),
	}
	filename := filepath.Join(t.TempDir(), "library.jar")
	if err := os.WriteFile(filename, zipFixture(t, members), 0o600); err != nil {
		t.Fatal(err)
	}
	components, err := scanJVM(filename, "library.jar")
	if err != nil || len(components) != 1 || len(components[0].Licenses) != 1 || components[0].Licenses[0] != "MIT" ||
		!components[0].LicensesComplete || len(components[0].LicenseEvidence) != 1 || components[0].LicenseEvidence[0] != "META-INF/LICENSE" {
		t.Fatalf("license evidence = %+v, %v", components, err)
	}
	members["META-INF/maven/org.example/shaded/pom.properties"] = []byte("groupId=org.example\nartifactId=shaded\nversion=2.1\n")
	if err := os.WriteFile(filename, zipFixture(t, members), 0o600); err != nil {
		t.Fatal(err)
	}
	components, err = scanJVM(filename, "library.jar")
	if err != nil || len(components) != 2 || len(components[0].Licenses) != 0 || len(components[1].Licenses) != 0 ||
		components[0].LicensesComplete || components[1].LicensesComplete {
		t.Fatalf("ambiguous license attribution = %+v, %v", components, err)
	}
}
