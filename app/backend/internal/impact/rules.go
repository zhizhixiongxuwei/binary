package impact

import (
	"binaryscan.local/backend/internal/sbom"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// A conservative target superset of the API named by the vendor, including all
// interpolator lookups. This is reachability, never an input-sanitization proof.
var builtin = Bundle{Version: "reviewed-java-20261120-v2", Rules: []Rule{{
	ID: "apache-commons-text-interpolation-v1", Vulnerability: "CVE-2022-42889", PURLPrefix: "pkg:maven/org.apache.commons/commons-text@",
	Sources:             []string{"https://commons.apache.org/proper/commons-text/security.html"},
	TargetClassPrefixes: []string{"org/apache/commons/text/StringSubstitutor", "org/apache/commons/text/lookup/"}, CodeCoverageComplete: true,
	Note: "Conservative interpolation API target superset; reachable does not prove untrusted input. No environment or attack exclusion is inferred from the advisory.",
}, {
	ID: "log4j-context-recursion-v1", Vulnerability: "CVE-2021-45105", PURLPrefix: "pkg:maven/org.apache.logging.log4j/log4j-core@",
	Sources:            []string{"https://logging.apache.org/security.html#CVE-2021-45105"},
	ConditionsComplete: true, Alternatives: [][]Condition{{
		{Key: "log4j.contextLookupPattern", Operator: "eq", Value: "true", Dimension: "environment"},
		{Key: "log4j.attackerControlledMdc", Operator: "eq", Value: "true", Dimension: "attack"},
	}}, Note: "Vendor-described recursion prerequisite; verified evidence must describe effective logging configuration and all deployed instances. Does not exclude other Log4j CVEs.",
}, {
	ID: "commons-fileupload-public-api-v1", Vulnerability: "CVE-2023-24998", PURLPrefix: "pkg:maven/commons-fileupload/commons-fileupload@",
	Sources: []string{"https://commons.apache.org/proper/commons-fileupload/security"}, AffectedVersions: "Apache advisory: Commons FileUpload 1.x before 1.5",
	TargetMethods: []MethodTarget{
		{"org/apache/commons/fileupload/FileUploadBase", "parseRequest", "(Lorg/apache/commons/fileupload/RequestContext;)Ljava/util/List;"},
		{"org/apache/commons/fileupload/FileUploadBase", "getItemIterator", "(Lorg/apache/commons/fileupload/RequestContext;)Lorg/apache/commons/fileupload/FileItemIterator;"},
	},
	Note: "Reviewed public upload-processing entry points. A witnessed path is triage evidence; this target list does not support an exclusion.",
}, {
	ID: "commons-compress-public-api-v1", Vulnerability: "CVE-2024-25710", PURLPrefix: "pkg:maven/org.apache.commons/commons-compress@",
	Sources: []string{"https://commons.apache.org/proper/commons-compress/security.html"}, AffectedVersions: "Apache advisory: 1.3 through 1.25.0",
	TargetMethods: []MethodTarget{
		{"org/apache/commons/compress/archivers/dump/DumpArchiveInputStream", "<init>", "(Ljava/io/InputStream;)V"},
		{"org/apache/commons/compress/archivers/dump/DumpArchiveInputStream", "getNextEntry", "()Lorg/apache/commons/compress/archivers/dump/DumpArchiveEntry;"},
	},
	Note: "Reviewed public archive-reading entry points. A witnessed path is triage evidence; this target list does not support an exclusion.",
}, {
	ID: "poi-ooxml-public-api-v1", Vulnerability: "CVE-2025-31672", PURLPrefix: "pkg:maven/org.apache.poi/poi-ooxml@",
	Sources: []string{"https://poi.apache.org/"}, AffectedVersions: "Apache advisory: poi-ooxml before 5.4.0",
	TargetMethods: []MethodTarget{
		{"org/apache/poi/openxml4j/opc/OPCPackage", "open", "(Ljava/io/InputStream;)Lorg/apache/poi/openxml4j/opc/OPCPackage;"},
		{"org/apache/poi/openxml4j/opc/OPCPackage", "open", "(Ljava/lang/String;)Lorg/apache/poi/openxml4j/opc/OPCPackage;"},
	},
	Note: "Reviewed public package-reading entry points. A witnessed path is triage evidence; this target list does not support an exclusion.",
}}}

var (
	methodOwner      = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(/[A-Za-z_$][A-Za-z0-9_$]*)*$`)
	methodName       = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	methodType       = `\[*(?:[BCDFIJSZ]|L[A-Za-z_$][A-Za-z0-9_$]*(?:/[A-Za-z_$][A-Za-z0-9_$]*)*;)`
	methodDescriptor = regexp.MustCompile(`^\((?:` + methodType + `)*\)(?:V|` + methodType + `)$`)
)

func (m MethodTarget) valid() bool {
	return len(m.Owner)+len(m.Name)+len(m.Descriptor) <= 1024 && methodOwner.MatchString(m.Owner) &&
		(methodName.MatchString(m.Name) || m.Name == "<init>" && strings.HasSuffix(m.Descriptor, ")V") ||
			m.Name == "<clinit>" && m.Descriptor == "()V") && methodDescriptor.MatchString(m.Descriptor)
}

func Rules() (Bundle, error) {
	b := builtin
	if path := os.Getenv("BINARY_IMPACT_RULE_BUNDLE"); path != "" {
		body, e := os.ReadFile(path)
		if e != nil {
			return b, e
		}
		if len(body) > 8<<20 {
			return b, fmt.Errorf("rule_bundle_limit")
		}
		if e = json.Unmarshal(body, &b); e != nil {
			return b, e
		}
		expected := os.Getenv("BINARY_IMPACT_RULE_SHA256")
		if len(expected) != 64 || expected != sbom.BytesDigest(body) {
			return b, fmt.Errorf("rule_bundle_digest_mismatch")
		}
	}
	if b.Version == "" || len(b.Rules) > 10000 {
		return b, fmt.Errorf("invalid_rule_bundle")
	}
	seen := map[string]bool{}
	for _, r := range b.Rules {
		if r.ID == "" || r.Vulnerability == "" || r.PURLPrefix == "" || len(r.Sources) == 0 || seen[r.ID] {
			return b, fmt.Errorf("invalid_rule_identity")
		}
		seen[r.ID] = true
		if len(r.TargetClassPrefixes) > 100 || len(r.TargetMethods) > 100 || len(r.TargetClassPrefixes) > 0 && len(r.TargetMethods) > 0 {
			return b, fmt.Errorf("invalid_rule_targets: %s", r.ID)
		}
		targets := map[MethodTarget]bool{}
		for _, m := range r.TargetMethods {
			if !m.valid() || targets[m] {
				return b, fmt.Errorf("invalid_rule_method: %s", r.ID)
			}
			targets[m] = true
		}
		for _, branch := range r.Alternatives {
			if len(branch) == 0 {
				return b, fmt.Errorf("empty_exploit_branch")
			}
			for _, c := range branch {
				if c.Key == "" || (c.Operator != "eq" && c.Operator != "neq") || (c.Dimension != "environment" && c.Dimension != "attack") {
					return b, fmt.Errorf("invalid_rule_condition")
				}
			}
		}
	}
	b.Digest = ""
	b.Digest = sbom.Digest(b)
	return b, nil
}
