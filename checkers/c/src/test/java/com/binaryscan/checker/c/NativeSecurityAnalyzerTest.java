package com.binaryscan.checker.c;

import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

final class NativeSecurityAnalyzerTest {
    @Test
    void reportsOnlyCorrelatedNativeBehavior() {
        String source = """
            void command_handler(int socket) {
                char command[128];
                recv(socket, command, sizeof(command), 0);
                system(command);
            }
            int credential_handler(char *input) {
                if (strcmp(input, "fixture-trigger") == 0) { return 1; }
                return verify_password(input);
            }
            void library_handler(int socket) {
                char input[128];
                recv(socket, input, sizeof(input), 0);
                if (strncmp(input, "fixture-trigger", 15) == 0) { dlopen(input, 1); }
            }
            void normal(int socket, char *file) {
                char unrelated[128];
                recv(socket, unrelated, sizeof(unrelated), 0);
                system(file);
                dlopen("fixture/approved-library", 1);
                if (strcmp(file, "fixture-route") == 0) { log_message(file); }
            }
            int verified(char *input) {
                if (verify_password(input)) {
                    if (strcmp(input, "fixture-route") == 0) { return 1; }
                }
                return 0;
            }
            """;
        var findings = new CAnalyzer().analyze(new Models.SourceFile("fixture.c", source));
        var suspicious = findings.stream().filter(finding -> RuleCatalog.rule(finding.ruleId()).category().equals("malicious_code")).toList();
        assertEquals(Set.of(NativeSecurityAnalyzer.REMOTE_EXECUTION, NativeSecurityAnalyzer.LIBRARY_LOADING,
            NativeSecurityAnalyzer.AUTH_BYPASS), suspicious.stream().map(Models.Finding::ruleId).collect(Collectors.toSet()));
        assertEquals(3, suspicious.size());
        assertTrue(suspicious.stream().allMatch(finding -> finding.evidence().containsKey("certainty")));
        assertEquals(1, findings.stream().filter(finding -> finding.ruleId().equals("cwe-78-command")).count());
    }

    @Test
    void detectsFixedCredentialUsesAndRedactsEvidence() {
        String source = """
            void inspect(char *input, MYSQL *connection) {
                char *password = "synthetic-known-pass";
                if (strcmp(input, password) == 0) { log_message(input); }
                curl_slist_append(0, "Authorization: Bearer synthetic-known-token");
                char *db = "host=db dbname=sample password=synthetic-known-dsn";
                PQconnectdb(db);
                unsigned char key[] = { 0x11, 0x23, 0x74, 0 };
                HMAC(0, key, sizeof(key), 0, 0, 0, 0);
                curl_slist_append(0, "Authorization: Bearer");
                PQconnectdb("host=db user=sample dbname=sample");
                char *api_token = getenv("TOKEN");
                char *passwd = "<placeholder>";
            }
            """;
        var findings = new CAnalyzer().analyze(new Models.SourceFile("fixture.c", source)).stream()
            .filter(finding -> RuleCatalog.rule(finding.ruleId()).category().equals("sensitive_information")).toList();
        assertEquals(Set.of(NativeSecurityAnalyzer.PASSWORD, NativeSecurityAnalyzer.TOKEN,
            NativeSecurityAnalyzer.CONNECTION, NativeSecurityAnalyzer.KEY),
            findings.stream().map(Models.Finding::ruleId).collect(Collectors.toSet()));
        assertEquals(4, findings.size());
        assertTrue(findings.stream().allMatch(finding -> Boolean.TRUE.equals(finding.evidence().get("redactSnippet"))));
        assertFalse(findings.toString().contains("synthetic-known"));
    }
}
