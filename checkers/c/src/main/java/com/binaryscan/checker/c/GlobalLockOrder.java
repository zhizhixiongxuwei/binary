package com.binaryscan.checker.c;

import org.antlr.v4.runtime.Token;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static com.binaryscan.checker.c.CAnalyzer.matching;
import static com.binaryscan.checker.c.CAnalyzer.text;

/** Emits paired acquisitions from a single uninterrupted recovered function. */
final class GlobalLockOrder {
    static final String RULE_ID = "cwe-833-global-mutex-lock-order";
    private static final Pattern GLOBAL = Pattern.compile("DAT_[0-9a-fA-F]{4,16}");
    private static final int MAX_ACQUISITIONS = 32;
    private static final int MAX_OBSERVATIONS = 64;
    private static final Set<String> CONTROL = Set.of("if", "else", "while", "do", "for", "switch", "goto", "case", "default", "break", "continue");
    private static final Map<String, MutexOperation> APIS = Map.of(
        "mtx_lock", new MutexOperation("c11", true), "mtx_unlock", new MutexOperation("c11", false),
        "pthread_mutex_lock", new MutexOperation("pthread", true), "pthread_mutex_unlock", new MutexOperation("pthread", false));

    private record MutexOperation(String api, boolean acquire) {}
    private record MutexSite(String name, int line, int column) {}

    private GlobalLockOrder() {}

    static List<Models.LockOrder> observe(List<Token> tokens, String path, String[] lines) {
        int body = 0;
        while (body < tokens.size() && !text(tokens.get(body), "{")) {
            if (isGlobal(tokens.get(body))) return List.of();
            body++;
        }
        if (body == tokens.size() || body == 0 || !text(tokens.get(body - 1), ")") ||
            matching(tokens, body, "{", "}") != tokens.size() - 1) return List.of();

        List<MutexSite> held = new ArrayList<>();
        List<Models.LockOrder> orders = new ArrayList<>();
        String api = "";
        int acquisitions = 0;
        int start = body + 1;
        for (int index = start; index < tokens.size() - 1; index++) {
            Token token = tokens.get(index);
            if (text(token, "{") || text(token, "}") || text(token, "?") || text(token, ":")) return List.of();
            if (!text(token, ";")) continue;
            List<Token> statement = tokens.subList(start, index);
            start = index + 1;
            if (statement.isEmpty()) continue;
            Token location = statement.getFirst();
            MutexOperation operation = APIS.get(location.getText());
            if (operation == null) {
                if (CONTROL.contains(location.getText()) || statement.stream().anyMatch(part -> isGlobal(part) || text(part, "(") || text(part, ")")) ||
                    (text(location, "return") && index != tokens.size() - 2)) return List.of();
                continue;
            }
            String target = mutexTarget(statement, operation.api());
            if (target == null) return List.of();
            if (!api.isEmpty() && !api.equals(operation.api())) return List.of();
            api = operation.api();
            if (operation.acquire()) {
                if (++acquisitions > MAX_ACQUISITIONS || held.stream().anyMatch(site -> site.name().equals(target)) ||
                    orders.size() + held.size() > MAX_OBSERVATIONS) return List.of();
                int line = location.getLine();
                int column = CAnalyzer.utf16Column(lines, line, location.getCharPositionInLine());
                for (MutexSite previous : held) {
                    orders.add(new Models.LockOrder(api, previous.name(), target, path, previous.line(), previous.column(), line, column));
                }
                held.add(new MutexSite(target, line, column));
            } else {
                if (held.isEmpty() || !held.getLast().name().equals(target)) return List.of();
                held.removeLast();
            }
        }
        return held.isEmpty() && start == tokens.size() - 1 ? orders : List.of();
    }

    private static String mutexTarget(List<Token> statement, String api) {
        if (statement.size() < 5 || !text(statement.get(1), "(") || !text(statement.getLast(), ")")) return null;
        int address = 2;
        if (statement.size() == 9 && text(statement.get(2), "(") &&
            text(statement.get(3), api.equals("c11") ? "mtx_t" : "pthread_mutex_t") &&
            text(statement.get(4), "*") && text(statement.get(5), ")")) address = 6;
        Token target = statement.get(address + 1);
        return address + 3 == statement.size() && text(statement.get(address), "&") && isGlobal(target) ? target.getText() : null;
    }

    private static boolean isGlobal(Token token) {
        return CAnalyzer.isIdentifier(token) && GLOBAL.matcher(token.getText()).matches();
    }
}
