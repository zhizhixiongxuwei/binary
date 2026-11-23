package com.binaryscan.checker.c;

import com.binaryscan.checker.c.grammar.PseudoCLexer;
import org.antlr.v4.runtime.Token;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static com.binaryscan.checker.c.CAnalyzer.*;

final class NativeSecurityAnalyzer {
    static final String REMOTE_EXECUTION = "c-suspicious-remote-execution";
    static final String AUTH_BYPASS = "c-hidden-authentication-bypass";
    static final String LIBRARY_LOADING = "c-suspicious-library-loading";
    static final String PASSWORD = "c-hardcoded-password";
    static final String TOKEN = "c-hardcoded-token";
    static final String CONNECTION = "c-hardcoded-connection-credentials";
    static final String KEY = "c-hardcoded-key-material";

    private static final int MAX_FUNCTION_TOKENS = 40_000;
    private static final Set<String> SECURITY_RULES = Set.of(REMOTE_EXECUTION, AUTH_BYPASS, LIBRARY_LOADING, PASSWORD, TOKEN, CONNECTION, KEY);
    private static final Set<String> NETWORK_READS = Set.of("recv", "recvfrom", "ssl_read", "ssl_peek", "winhttpreaddata", "internetreadfile");
    private static final Set<String> COMMANDS = Set.of("system", "popen", "wsystem", "wpopen");
    private static final Set<String> LOADERS = Set.of("dlopen", "dlmopen", "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "loadlibrary", "loadlibraryex");
    private static final Set<String> COMPARE = Set.of("strcmp", "strncmp", "strcasecmp", "strncasecmp", "wcscmp", "memcmp", "timingsafe_bcmp", "crypto_memcmp");
    private static final Set<String> VERIFIERS = Set.of("authenticate", "authenticate_user", "verify_password", "check_password", "verify_credential", "verify_credentials", "check_credentials", "validate_password", "pam_authenticate");
    private static final Set<String> PASSWORD_NAMES = Set.of("password", "passwd", "auth_password", "auth_pass", "expected_password", "admin_password", "login_password");
    private static final Set<String> TOKEN_NAMES = Set.of("api_token", "access_token", "auth_token", "bearer_token", "api_key");
    private static final Set<String> PLACEHOLDERS = Set.of("", "null", "none", "[redacted]", "redacted", "***", "your_password", "your_token", "your_api_key");
    private static final Set<String> AUTHORIZATION_HEADERS = Set.of("authorization", "proxy-authorization", "x-api-key", "x-auth-token");
    private static final Map<String, Integer> KEY_ARGUMENTS = Map.of("evp_encryptinit_ex", 3, "evp_decryptinit_ex", 3, "evp_cipherinit_ex", 3,
        "hmac", 1, "hmac_init_ex", 1, "bcryptgeneratesymmetrickey", 4, "aes_set_encrypt_key", 0, "aes_set_decrypt_key", 0);
    private static final Pattern DSN_PASSWORD = Pattern.compile("(?i)(?:^|[;\\s?&])(?:password|pwd)\\s*[:=]\\s*('(?:[^']*)'|\"[^\"]*\"|[^;\\s&]+)");
    private static final Pattern URL_PASSWORD = Pattern.compile("(?i)://[^/@:\\s]+:([^/@\\s]+)@");
    private static final Pattern PRIVATE_PEM = Pattern.compile("(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\\s*(?:\\\\[nr]\\s*)?[A-Za-z0-9+/]{8,}");

    private NativeSecurityAnalyzer() {}

    interface FindingSink {
        void add(Token token, String rule, String message, Map<String, Object> evidence);
    }

    private record Fact(String value, boolean bytes, Token origin, boolean external, String comparedVariable) {}
    private record Trigger(String variable, Token site, int from, int to) {}
    private record Verification(Token site, List<String> variables, String result) {}
    private record SensitiveFinding(Token site, String rule, String message, Token origin) {}

    static boolean analyze(List<Token> tokens, List<CallSite> calls, Set<String> enabled, FindingSink sink) {
        if (enabled.stream().noneMatch(SECURITY_RULES::contains)) return true;
        boolean complete = true;
        Map<Integer, CallSite> callsAt = new HashMap<>();
        for (CallSite call : calls) callsAt.put(call.nameIndex(), call);
        for (int i = 0; i < tokens.size(); i++) {
            if (!text(tokens.get(i), "{")) continue;
            int end = matching(tokens, i, "{", "}");
            if (end < 0) return false;
            if (i > 0 && text(tokens.get(i - 1), ")")) {
                if (end - i > MAX_FUNCTION_TOKENS) {
                    complete = false;
                } else if (!new FunctionAnalysis(tokens, callsAt, enabled, sink).analyze(i + 1, end)) {
                    complete = false;
                }
            }
            i = end;
        }
        return complete;
    }

    private static final class FunctionAnalysis {
        private final List<Token> tokens;
        private final Map<Integer, CallSite> calls;
        private final Set<String> enabled;
        private final FindingSink sink;
        private final Map<String, Fact> locals = new HashMap<>();
        private final Map<Integer, SensitiveFinding> secrets = new LinkedHashMap<>();
        private final List<Trigger> triggers = new ArrayList<>();
        private final List<Verification> verifiers = new ArrayList<>();
        private final List<Map<String, Fact>> outerFacts = new ArrayList<>();

        FunctionAnalysis(List<Token> tokens, Map<Integer, CallSite> calls, Set<String> enabled, FindingSink sink) {
            this.tokens = tokens;
            this.calls = calls;
            this.enabled = enabled;
            this.sink = sink;
        }

        boolean analyze(int start, int end) {
            boolean complete = true;
            for (int i = start; i < end; i++) {
                Token token = tokens.get(i);
                if (text(token, "{")) {
                    // Nested block mutations are conservatively forgotten when leaving the block.
                    if (outerFacts.size() >= 64 || locals.size() > 512) {
                        complete = false;
                        break;
                    }
                    outerFacts.add(new HashMap<>(locals));
                } else if (text(token, "}") && !outerFacts.isEmpty()) {
                    Map<String, Fact> outer = outerFacts.removeLast();
                    outer.entrySet().removeIf(entry -> !entry.getValue().equals(locals.get(entry.getKey())));
                    locals.clear();
                    locals.putAll(outer);
                }
                if (text(token, "if")) {
                    Trigger trigger = triggerAt(i, end);
                    if (trigger != null) triggers.add(trigger);
                }
                if (isIdentifier(token)) {
                    int after = i + 1;
                    if (after < end && text(tokens.get(after), "[")) {
                        int close = matching(tokens, after, "[", "]");
                        if (close >= 0) after = close + 1;
                    }
                    if (after + 1 < end && text(tokens.get(after), "=") && !text(tokens.get(after + 1), "=")) {
                        int stop = assignmentEnd(after + 1, end);
                        Fact fact = fact(tokens.subList(after + 1, stop));
                        if (fact == null) locals.remove(token.getText());
                        else {
                            locals.put(token.getText(), fact);
                            assignmentSecret(token, fact);
                        }
                        // An initializer list is data, not a lexical scope.
                        if (after + 1 < stop && text(tokens.get(after + 1), "{")) i = stop - 1;
                    }
                }
                CallSite call = calls.get(i);
                if (call != null && call.closeIndex() < end) inspectCall(call);
                if (token.getType() == PseudoCLexer.StringLiteral && enabled.contains(KEY)) {
                    int until = i + 1;
                    while (until < end && tokens.get(until).getType() == PseudoCLexer.StringLiteral) until++;
                    if (PRIVATE_PEM.matcher(stringLiteralValue(tokens.subList(i, until))).find()) {
                        secret(token, KEY, "源码包含固定私钥材料。", token);
                    }
                }
            }
            detectAuthenticationBypass();
            for (SensitiveFinding finding : secrets.values()) {
                sink.add(finding.site, finding.rule, finding.message, Map.of("redactSnippet", true,
                    "valueLocationLine", finding.origin.getLine(), "secretValue", "[REDACTED]"));
            }
            return complete;
        }

        private int assignmentEnd(int from, int limit) {
            int parens = 0;
            int braces = 0;
            int brackets = 0;
            for (int i = from; i < Math.min(limit, from + 512); i++) {
                String value = tokens.get(i).getText();
                if (parens == 0 && braces == 0 && brackets == 0 && (value.equals(";") || value.equals(",") || value.equals("}"))) return i;
                switch (value) {
                    case "(" -> parens++;
                    case ")" -> parens--;
                    case "{" -> braces++;
                    case "}" -> braces--;
                    case "[" -> brackets++;
                    case "]" -> brackets--;
                    default -> {}
                }
            }
            return from;
        }

        private Fact fact(List<Token> expression) {
            List<Token> raw = stripOuterParentheses(expression);
            // The decompiler commonly inserts a cast immediately before an argument.
            if (raw.size() > 3 && text(raw.getFirst(), "(")) {
                int close = matching(raw, 0, "(", ")");
                if (close >= 2 && close < raw.size() - 1
                    && raw.subList(1, close).stream().allMatch(t -> isIdentifier(t) || text(t, "*"))) {
                    raw = raw.subList(close + 1, raw.size());
                }
            }
            if (raw.isEmpty()) return null;
            if (isStringLiteral(raw)) return new Fact(stringLiteralValue(raw), false, raw.getFirst(), false, null);
            if (raw.size() >= 3 && text(raw.getFirst(), "{") && text(raw.getLast(), "}")
                && raw.subList(1, raw.size() - 1).stream().allMatch(t -> t.getType() == PseudoCLexer.Number
                    || t.getType() == PseudoCLexer.CharacterLiteral || text(t, ","))) {
                return new Fact(null, true, raw.getFirst(), false, null);
            }
            CallSite comparison = calls.get(raw.getFirst().getTokenIndex());
            if (comparison != null && COMPARE.contains(symbol(comparison)) && comparison.arguments().size() >= 2
                && comparison.closeIndex() == raw.getLast().getTokenIndex()) {
                String compared = comparisonVariable(comparison);
                if (compared != null) return new Fact(null, false, comparison.name(), false, compared);
            }
            String name = variable(raw);
            return name == null ? null : locals.get(name);
        }

        private Trigger triggerAt(int index, int end) {
            if (index + 1 >= end || !text(tokens.get(index + 1), "(")) return null;
            int close = matching(tokens, index + 1, "(", ")");
            if (close < 0 || close + 1 >= end) return null;
            int compare = index + 2;
            for (; compare < close && text(tokens.get(compare), "("); compare++) {}
            CallSite call = calls.get(compare);
            String variable;
            Token site;
            int relationStart;
            if (call != null && COMPARE.contains(symbol(call)) && call.arguments().size() >= 2) {
                variable = comparisonVariable(call);
                site = call.name();
                relationStart = call.closeIndex() + 1;
            } else {
                if (compare >= close || !isIdentifier(tokens.get(compare))) return null;
                Fact comparison = locals.get(tokens.get(compare).getText());
                if (comparison == null) return null;
                variable = comparison.comparedVariable;
                site = comparison.origin;
                relationStart = compare + 1;
            }
            if (variable == null || relationStart > close) return null;
            List<Token> relation = tokens.subList(relationStart, close).stream()
                .filter(token -> !text(token, ")")).toList();
            boolean positive = relation.size() == 3 && text(relation.get(0), "=")
                && text(relation.get(1), "=") && integer(relation.subList(2, 3)).filter(n -> n.signum() == 0).isPresent();
            if (!positive) return null;
            int from = close + 1;
            int to = text(tokens.get(from), "{") ? matching(tokens, from, "{", "}") : assignmentEnd(from, end);
            return to < from ? null : new Trigger(variable, site, from, to);
        }

        private String comparisonVariable(CallSite call) {
            for (int i = 0; i < 2; i++) {
                String name = variable(argument(call, i));
                Fact other = fact(argument(call, 1 - i));
                if (name != null && other != null && fixed(other.value)) return name;
            }
            return null;
        }

        private void inspectCall(CallSite call) {
            String name = symbol(call);
            if (NETWORK_READS.contains(name)) {
                List<Token> target = argument(call, 1);
                String variable = variable(target);
                if (variable != null) locals.put(variable, new Fact(null, false, call.name(), true, null));
            }
            if (enabled.contains(AUTH_BYPASS) && VERIFIERS.contains(name)) {
                int index = call.nameIndex();
                String target = index >= 2 && text(tokens.get(index - 1), "=") && isIdentifier(tokens.get(index - 2))
                    ? tokens.get(index - 2).getText() : null;
                if (target != null || usedAsVerification(call)) {
                    List<String> args = call.arguments().stream().map(NativeSecurityAnalyzer::variable).filter(v -> v != null).toList();
                    if (!args.isEmpty()) verifiers.add(new Verification(call.name(), args, target));
                }
            }
            if (enabled.contains(REMOTE_EXECUTION) && COMMANDS.contains(name)) {
                Fact command = fact(argument(call, 0));
                Trigger gate = externalTrigger(call);
                if (command != null && (command.external || gate != null && fixed(command.value))) {
                    suspicious(call, REMOTE_EXECUTION, gate, command, "外部输入或特殊触发条件关联到命令执行。");
                }
            }
            if (enabled.contains(LIBRARY_LOADING) && LOADERS.contains(name)) {
                Fact library = fact(argument(call, name.equals("dlmopen") ? 1 : 0));
                Trigger gate = externalTrigger(call);
                if (gate != null && library != null && library.external) {
                    suspicious(call, LIBRARY_LOADING, gate, library, "特殊触发分支使用外部输入指定的动态库路径。");
                }
            }
            if (enabled.contains(PASSWORD) && (COMPARE.contains(name) || VERIFIERS.contains(name))) {
                for (int i = 0; i < 2; i++) {
                    String other = variable(argument(call, 1 - i));
                    Fact literal = fact(argument(call, i));
                    if (literal != null && fixed(literal.value)
                        && (VERIFIERS.contains(name) || other != null && PASSWORD_NAMES.contains(other.toLowerCase(Locale.ROOT)))) {
                        secret(call.name(), PASSWORD, "认证比较或校验使用固定密码。", literal.origin);
                    }
                }
            }
            if (enabled.contains(TOKEN)) {
                for (int i = 0; i < call.arguments().size(); i++) {
                    Fact literal = fact(argument(call, i));
                    if (literal == null || !fixed(literal.value)) continue;
                    if (name.equals("curl_slist_append") && inlineCredentialHeader(literal.value)
                        || name.equals("curl_easy_setopt") && i == 2 && isOption(argument(call, 1), "CURLOPT_XOAUTH2_BEARER")
                        || (name.equals("set_header") || name.equals("http_set_header")) && i > 0 && isCredentialHeader(fact(argument(call, i - 1)))) {
                        secret(call.name(), TOKEN, "认证头或令牌设置使用固定值。", literal.origin);
                    }
                }
            }
            if (enabled.contains(CONNECTION)) {
                int argument = switch (name) {
                    case "mysql_real_connect" -> 3;
                    case "pqconnectdb", "pqconnectdb_async", "pqconnectstart" -> 0;
                    case "sqldriverconnect", "sqldriverconnecta", "sqldriverconnectw" -> 2;
                    case "sqlconnect", "sqlconnecta", "sqlconnectw" -> 5;
                    default -> -1;
                };
                if (argument >= 0) {
                    Fact literal = fact(argument(call, argument));
                    if (literal != null && fixed(literal.value)
                        && (name.startsWith("mysql_") || name.startsWith("sqlconnect") || dsnHasPassword(literal.value))) {
                        secret(call.name(), CONNECTION, "连接调用使用固定凭据。", literal.origin);
                    }
                }
            }
            Integer keyIndex = KEY_ARGUMENTS.get(name);
            if (enabled.contains(KEY) && keyIndex != null) {
                Fact key = fact(argument(call, keyIndex));
                if (key != null && (key.bytes || fixed(key.value))) {
                    secret(call.name(), KEY, "密码学接口使用固定密钥材料。", key.origin);
                }
            }
        }

        private boolean usedAsVerification(CallSite call) {
            int index = call.nameIndex();
            return index > 0 && text(tokens.get(index - 1), "return")
                || index > 1 && text(tokens.get(index - 1), "(") && text(tokens.get(index - 2), "if");
        }

        private Trigger externalTrigger(CallSite at) {
            for (int i = triggers.size() - 1; i >= 0; i--) {
                Trigger candidate = triggers.get(i);
                if (candidate.from <= at.nameIndex() && at.nameIndex() < candidate.to) {
                    Fact input = locals.get(candidate.variable);
                    if (input != null && input.external) return candidate;
                }
            }
            return null;
        }

        private void detectAuthenticationBypass() {
            if (!enabled.contains(AUTH_BYPASS)) return;
            for (Trigger trigger : triggers) {
                int start = trigger.from + (text(tokens.get(trigger.from), "{") ? 1 : 0);
                if (start >= trigger.to) continue;
                for (Verification verifier : verifiers) {
                    if (!verifier.variables.contains(trigger.variable)
                        || verifier.site.getTokenIndex() <= tokens.get(trigger.to).getTokenIndex()) continue;
                    boolean bypass = verifier.result == null ? successReturn(start) : successAssignment(trigger, start, verifier);
                    if (bypass) {
                        sink.add(tokens.get(start), AUTH_BYPASS, "特殊输入分支建立认证成功，绕过可见的常规凭据校验。",
                            Map.of("certainty", "suspected", "triggerLine", trigger.site.getLine(), "verifierLine", verifier.site.getLine()));
                        break;
                    }
                }
            }
        }

        private boolean successReturn(int index) {
            return index + 2 < tokens.size() && text(tokens.get(index), "return")
                && successValue(tokens.get(index + 1)) && text(tokens.get(index + 2), ";");
        }

        private boolean successAssignment(Trigger trigger, int start, Verification verifier) {
            if (start + 3 >= tokens.size() || start + 3 + (text(tokens.get(trigger.from), "{") ? 1 : 0) != trigger.to
                || !text(tokens.get(start), verifier.result) || !text(tokens.get(start + 1), "=")
                || !successValue(tokens.get(start + 2)) || !text(tokens.get(start + 3), ";")) return false;
            int alternative = trigger.to + 1;
            if (alternative + 1 >= tokens.size() || !text(tokens.get(alternative), "else")) return false;
            int body = alternative + 1;
            boolean braced = text(tokens.get(body), "{");
            if (braced) body++;
            CallSite call = calls.get(verifier.site.getTokenIndex());
            if (call == null || body + 2 != call.nameIndex() || call.closeIndex() + 1 >= tokens.size()
                || !text(tokens.get(call.closeIndex() + 1), ";")) return false;
            int after = call.closeIndex() + 2;
            if (braced) {
                if (after >= tokens.size() || !text(tokens.get(after), "}")) return false;
                after++;
            }
            return after + 2 < tokens.size() && text(tokens.get(after), "return")
                && text(tokens.get(after + 1), verifier.result) && text(tokens.get(after + 2), ";");
        }

        private static boolean successValue(Token token) {
            return text(token, "true") || integer(List.of(token)).filter(n -> n.equals(java.math.BigInteger.ONE)).isPresent();
        }

        private void assignmentSecret(Token target, Fact literal) {
            if (!fixed(literal.value)) return;
            String name = target.getText().toLowerCase(Locale.ROOT);
            if (enabled.contains(TOKEN) && TOKEN_NAMES.contains(name)) {
                secret(target, TOKEN, "明确的令牌变量使用固定值。", literal.origin);
            }
            if (enabled.contains(PASSWORD) && PASSWORD_NAMES.contains(name)) {
                secret(target, PASSWORD, "明确的密码变量使用固定值。", literal.origin);
            }
            if (enabled.contains(CONNECTION) && Set.of("dsn", "connection_string", "db_url", "database_url").contains(name)
                && dsnHasPassword(literal.value)) {
                secret(target, CONNECTION, "连接串包含固定凭据。", literal.origin);
            }
        }

        private void suspicious(CallSite at, String rule, Trigger gate, Fact argument, String message) {
            Fact input = gate == null ? argument : locals.get(gate.variable);
            Map<String, Object> evidence = new HashMap<>();
            evidence.put("certainty", "suspected");
            evidence.put("inputLine", input.origin.getLine());
            evidence.put("useLine", at.name().getLine());
            evidence.put("argumentControlled", argument.external);
            evidence.put("maliciousIntentProven", false);
            if (gate != null) evidence.put("triggerLine", gate.site.getLine());
            sink.add(at.name(), rule, message, evidence);
        }

        private void secret(Token site, String rule, String message, Token origin) {
            var finding = new SensitiveFinding(site, rule, message, origin);
            secrets.merge(origin.getTokenIndex(), finding, (old, candidate) ->
                secretPriority(candidate.rule) > secretPriority(old.rule) ? candidate : old);
        }

        private static int secretPriority(String rule) {
            return switch (rule) {
                case CONNECTION, KEY -> 3;
                case TOKEN -> 2;
                default -> 1;
            };
        }
    }

    private static String symbol(CallSite call) { return normalizeSymbol(call.name().getText()); }

    private static List<Token> argument(CallSite call, int index) {
        return index < call.arguments().size() ? call.arguments().get(index) : List.of();
    }

    private static boolean isOption(List<Token> tokens, String option) {
        return tokens.size() == 1 && text(tokens.getFirst(), option);
    }

    private static String variable(List<Token> input) {
        List<Token> tokens = stripOuterParentheses(input);
        if (!tokens.isEmpty() && (text(tokens.getFirst(), "&") || text(tokens.getFirst(), "*"))) tokens = tokens.subList(1, tokens.size());
        if (!tokens.isEmpty() && isIdentifier(tokens.getFirst()) && (tokens.size() == 1
            || tokens.size() == 4 && text(tokens.get(1), "[") && tokens.get(2).getType() == PseudoCLexer.Number && text(tokens.get(3), "]"))) {
            return tokens.getFirst().getText();
        }
        return null;
    }

    private static boolean fixed(String value) {
        if (value == null) return false;
        String trimmed = value.strip();
        return !PLACEHOLDERS.contains(trimmed.toLowerCase(Locale.ROOT)) && !trimmed.startsWith("$") && !trimmed.startsWith("<");
    }

    private static boolean dsnHasPassword(String value) {
        for (Pattern pattern : List.of(DSN_PASSWORD, URL_PASSWORD)) {
            var matcher = pattern.matcher(value);
            if (matcher.find() && fixed(matcher.group(1).replaceAll("^['\"]|['\"]$", ""))) return true;
        }
        return false;
    }

    private static boolean isCredentialHeader(Fact header) {
        return header != null && header.value != null && AUTHORIZATION_HEADERS.contains(header.value.strip().toLowerCase(Locale.ROOT));
    }

    private static boolean inlineCredentialHeader(String value) {
        int colon = value.indexOf(':');
        if (colon <= 0 || !AUTHORIZATION_HEADERS.contains(value.substring(0, colon).strip().toLowerCase(Locale.ROOT))) return false;
        String credential = value.substring(colon + 1).strip();
        if (credential.regionMatches(true, 0, "Bearer ", 0, 7)) credential = credential.substring(7).strip();
        return !credential.equalsIgnoreCase("bearer") && fixed(credential);
    }
}
