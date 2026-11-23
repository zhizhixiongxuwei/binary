package com.binaryscan.checker.java;

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

final class SensitiveCredentials {
    private static final String PASSWORD = "java-hardcoded-password";
    private static final String TOKEN = "java-hardcoded-token";
    private static final String CONNECTION = "java-hardcoded-connection-credentials";
    private static final Set<String> PASSWORD_FIELDS = Set.of("password", "authpassword", "adminpassword", "loginpassword");
    private static final Set<String> TOKEN_FIELDS = Set.of("apitoken", "accesstoken", "authtoken", "bearertoken", "apikey");
    private static final Set<String> CONNECTION_FIELDS = Set.of("dbpassword", "databasepassword", "redispassword", "datasourcepassword");
    private static final Set<String> URL_FIELDS = Set.of("jdbcurl", "dburl", "databaseurl", "connectionstring");
    private static final Set<String> PLACEHOLDERS = Set.of("", "null", "none", "redacted", "[redacted]", "***", "your_password", "your_token", "your_api_key");
    private static final Pattern URL_CREDENTIALS = Pattern.compile("(?i)://[^/@:\\s]+:([^/@\\s]+)@");
    private static final Pattern PARAMETER_CREDENTIALS = Pattern.compile("(?i)(?:[;?&]|^)(?:password|pwd)=([^;?&]+)");
    private static final Set<String> HEADER_METHODS = Set.of("header", "addHeader", "setHeader", "setRequestProperty", "addRequestProperty", "add", "set");
    private static final Set<String> TOKEN_HEADERS = Set.of("authorization", "proxy-authorization", "x-api-key", "x-auth-token");

    private SensitiveCredentials() {}

    interface FindingSink {
        void add(String rule, Node node, String message);
    }

    static Map<String, Object> redactedEvidence(String rule) {
        return Map.of("ruleFamily", rule, "secretValue", "[REDACTED]", "redactSnippet", true);
    }

    static void analyze(CompilationUnit unit, Set<String> enabled, FindingSink report) {
        if (!enabled.contains(PASSWORD) && !enabled.contains(TOKEN) && !enabled.contains(CONNECTION)) return;
        for (var call : unit.findAll(MethodCallExpr.class)) {
            String name = call.getNameAsString();
            String scope = call.getScope().map(Expression::toString).orElse("");
            String type = call.getScope().map(receiver -> ExpressionFacts.declaredType(receiver, call)).orElse("");
            if (enabled.contains(CONNECTION)) {
                if (name.equals("getConnection") && (scope.equals("DriverManager") || scope.equals("java.sql.DriverManager"))) {
                    if (fixed(argument(call, 2)) || hasConnectionSecret(argument(call, 0))) {
                        report.add(CONNECTION, call, "数据库连接使用固定凭据。");
                    }
                }
                if ((type.endsWith("DataSource") || type.endsWith("HikariConfig")) && name.equals("setPassword") && fixed(argument(call, 0))) {
                    report.add(CONNECTION, call, "数据源使用固定密码。");
                }
            }
            if (enabled.contains(PASSWORD) && (name.equals("withPassword") || name.equals("setPassword") || name.equals("password"))
                && !type.endsWith("DataSource") && !type.endsWith("HikariConfig") && fixed(argument(call, 0))) {
                report.add(PASSWORD, call, "密码设置使用固定值。");
            }
            if (enabled.contains(TOKEN) && HEADER_METHODS.contains(name) && TOKEN_HEADERS.contains(argument(call, 0).toLowerCase(Locale.ROOT))) {
                String value = argument(call, 1);
                if (value.regionMatches(true, 0, "Bearer ", 0, 7)) value = value.substring(7).strip();
                if (!value.equalsIgnoreCase("Bearer") && fixed(value)) {
                    report.add(TOKEN, call, "认证请求头使用固定凭据。");
                }
            }
        }
        // A named fixed credential declaration is also visible when its use
        // site was not recovered by the decompiler.
        for (var variable : unit.findAll(VariableDeclarator.class)) {
            String name = variable.getNameAsString().toLowerCase(Locale.ROOT).replace("_", "");
            String value = variable.getInitializer().flatMap(ExpressionFacts::constantString).orElse("");
            if (enabled.contains(CONNECTION) && (CONNECTION_FIELDS.contains(name) && fixed(value)
                || URL_FIELDS.contains(name) && hasConnectionSecret(value))) {
                report.add(CONNECTION, variable, "连接设置包含固定凭据。");
            } else if (enabled.contains(TOKEN) && TOKEN_FIELDS.contains(name) && fixed(value)) {
                report.add(TOKEN, variable, "令牌变量使用固定凭据。");
            } else if (enabled.contains(PASSWORD) && PASSWORD_FIELDS.contains(name) && fixed(value)) {
                report.add(PASSWORD, variable, "密码变量使用固定凭据。");
            }
        }
    }

    private static String argument(MethodCallExpr call, int index) {
        return index < call.getArguments().size() ? ExpressionFacts.constantString(call.getArgument(index)).orElse("") : "";
    }

    private static boolean hasConnectionSecret(String value) {
        for (Pattern pattern : Set.of(URL_CREDENTIALS, PARAMETER_CREDENTIALS)) {
            var match = pattern.matcher(value);
            if (match.find() && fixed(match.group(1))) return true;
        }
        return false;
    }

    private static boolean fixed(String value) {
        String text = value.strip();
        return !PLACEHOLDERS.contains(text.toLowerCase(Locale.ROOT)) && !text.startsWith("$") && !text.startsWith("<");
    }
}
