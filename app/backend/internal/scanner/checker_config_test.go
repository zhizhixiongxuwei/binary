package scanner

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"database/sql"
	"os"
	"path/filepath"
	"strings"

	"binaryscan.local/backend/internal/checkrules"
	"binaryscan.local/backend/internal/config"
	"testing"
)

func TestNativeConfigurationRulesAcrossSupportedFormats(t *testing.T) {
	fixtures := map[string]string{
		"agent.ini":  "[server]\ndebug=true\n[management]\nenabled=true\nbind=0.0.0.0:18080\n[management.auth]\nenabled=false\n[tls]\nverify_peer=false\n",
		"agent.conf": "server.debug = true # test\nmanagement.enabled=true\nmanagement.bind=[::]:18080\nmanagement.auth.enabled=false\ntls.verify_peer=false\n",
		"agent.yaml": "server:\n  debug: true\nmanagement:\n  enabled: true\n  bind: 192.0.2.5\n  auth:\n    enabled: false\ntls:\n  verify_peer: false\n",
		"agent.json": "{\"server\":{\"debug\":true},\"management\":{\"enabled\":true,\"bind\":\"0.0.0.0\",\"auth\":{\"enabled\":false}},\"tls\":{\"verify_peer\":false}}",
	}
	for filename, body := range fixtures {
		t.Run(filename, func(t *testing.T) {
			docs, err := configFileDocuments(filename, []byte(body))
			if err != nil || len(docs) != 1 {
				t.Fatalf("docs=%v err=%v", docs, err)
			}
			hits, applicable := configFindings(docs[0], "c")
			if !applicable || len(hits) != 3 {
				t.Fatalf("hits=%+v applicable=%v", hits, applicable)
			}
			for _, hit := range hits {
				if hit.line < 1 {
					t.Fatalf("missing location: %+v", hit)
				}
			}
		})
	}
}

func TestConfigurationRuleBoundaries(t *testing.T) {
	docs, err := configFileDocuments("agent.yaml", []byte("management: {enabled: true, bind: '127.0.0.1:18080', auth: {enabled: false}}\nmodule: {debug: true, verify_peer: false}\ntls: {verify_peer: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if hits, applicable := configFindings(docs[0], "c"); !applicable || len(hits) != 0 {
		t.Fatalf("safe values produced %+v", hits)
	}
	for _, malformed := range []string{"{\"server\": }", "{\"server\":{\"debug\":true,\"debug\":false}}", "debug: &debug true\nserver:\n  debug: *debug"} {
		filename := "agent.json"
		if !strings.HasPrefix(malformed, "{") {
			filename = "agent.yaml"
		}
		if _, err := configFileDocuments(filename, []byte(malformed)); err == nil {
			t.Fatalf("ambiguous or malformed configuration accepted")
		}
	}
	if !configMatchesBinary("bin/agent.conf", "bin/agent.exe") || !configMatchesBinary("bin/agent.yml", "bin/agent") ||
		configMatchesBinary("etc/agent.conf", "bin/agent") || configMatchesBinary("bin/other.conf", "bin/agent") {
		t.Fatal("configuration was assigned to the wrong archive sample")
	}
}

func TestJavaConfigurationAndSensitiveFindings(t *testing.T) {
	body := "server.error.include-stacktrace=always\nmanagement.endpoints.web.exposure.include=health,env,heapdump\nmanagement.endpoints.web.exposure.exclude=env\nspring.cloud.gateway.server.webflux.httpclient.ssl.useInsecureTrustManager=true\nspring.datasource.url=jdbc:fixture://sample:synthetic-connection@localhost/db\nspring.security.user.password=synthetic-password\nauth.token=synthetic-token\n"
	docs, err := configFileDocuments("application.properties", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	hits, applicable := configFindings(docs[0], "java")
	if !applicable || len(hits) != 6 {
		t.Fatalf("hits=%+v", hits)
	}
	if actuatorExposure("health,env", "env") || actuatorExposure("*", "*") {
		t.Fatal("excluded management endpoints were reported")
	}
}

func TestAndroidConfigurationReadsOnlySupportedAssets(t *testing.T) {
	tmp := t.TempDir()
	file, err := os.Create(filepath.Join(tmp, "fixture.apk"))
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	for name, content := range map[string]string{
		"assets/application.properties": "server.error.include-stacktrace=always",
		"assets/safe.yaml":              "server: {error: {include-stacktrace: never}}",
		"res/hidden.properties":         "server.error.include-stacktrace=always",
		"AndroidManifest.xml":           "not part of the text configuration scope",
	} {
		out, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := out.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	worker := Executor{cfg: config.Config{Worker: config.Worker{BlobRoot: tmp}}}
	project := checkerProject{
		language: "java", selection: &checkrules.Selection{Categories: map[string]string{
			"java-config-error-stacktrace": checkrules.ConfigurationSecurity,
		}},
		input: spotBugsInput{storageKey: sql.NullString{String: "fixture.apk", Valid: true},
			sizeBytes: sql.NullInt64{Int64: int64(len(body)), Valid: true}, sha256: digest[:],
			detectedFormat: sql.NullString{String: "apk", Valid: true}},
	}
	findings, coverage, err := worker.checkConfiguration(context.Background(), project, nil)
	if err != nil || coverage == nil || coverage.Status != "checked" || len(coverage.Files) != 2 ||
		len(findings) != 1 || findings[0].Path != "assets/application.properties" || findings[0].Line != 1 {
		t.Fatalf("APK findings=%+v coverage=%+v err=%v", findings, coverage, err)
	}
	project.input.detectedFormat.String = "dex"
	findings, coverage, err = worker.checkConfiguration(context.Background(), project, nil)
	if err != nil || coverage.Status != "no_input" || len(findings) != 0 {
		t.Fatalf("DEX findings=%+v coverage=%+v err=%v", findings, coverage, err)
	}
}
