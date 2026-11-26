package com.binaryscan.checker.c;

import org.antlr.v4.runtime.Token;

import java.math.BigInteger;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.binaryscan.checker.c.CAnalyzer.*;

/** Tracks only explicit facts in an uninterrupted sequence of simple local statements. */
final class LocalSafety {
    static final String HEAP_READ = "cwe-125-local-heap-read";
    static final String HEAP_WRITE = "cwe-787-local-heap-write";
    static final String NULL_DEREF = "cwe-476-local-null-deref";
    static final String UNINITIALIZED = "cwe-457-local-uninitialized-read";
    static final String DOUBLE_FREE = "cwe-415-local-double-free";
    static final String USE_AFTER_FREE = "cwe-416-local-use-after-free";
    static final String WRONG_DEALLOCATOR = "cwe-762-local-mismatched-free";
    static final String INTEGER_RANGE = "cwe-190-local-integer-range";
    static final String MUTEX_REACQUIRE = "cwe-833-local-mutex-reacquire";
    static final String TYPE_MISMATCH = "cwe-843-local-type-width-mismatch";
    static final Set<String> RULE_IDS = Set.of(HEAP_READ, HEAP_WRITE, NULL_DEREF, UNINITIALIZED,
        DOUBLE_FREE, USE_AFTER_FREE, WRONG_DEALLOCATOR, INTEGER_RANGE, MUTEX_REACQUIRE, TYPE_MISMATCH);

    private static final Set<String> CONTROL = Set.of("if", "else", "while", "do", "for", "switch", "goto", "case", "default", "break", "continue");
    private static final Set<String> BYTE_TYPES = Set.of("char", "signed char", "unsigned char", "byte", "undefined1", "int8_t", "uint8_t");
    private static final Set<String> ALLOCATORS = Set.of("malloc", "calloc", "aligned_alloc", "_aligned_malloc");
    private static final Set<String> MUTEX_APIS = Set.of("mtx_init", "mtx_lock", "mtx_unlock", "mtx_destroy");
    private static final Set<String> NON_CALL_IDENTIFIERS = Set.of("return", "sizeof", "_Alignof");
    private static final Set<String> UNARY_LEFT_CONTEXT = Set.of("return", "(", "=", "+", "-", "!");
    private static final Set<String> COMPOUND_ASSIGNMENT = Set.of("+", "-", "*", "/", "%", "&", "|", "^");
    private static final Map<String, String> RELEASES = Map.of("free", "c-heap", "_aligned_free", "aligned-heap");
    private static final int MAX_STATEMENT_TOKENS = 4096;

    private enum State { UNKNOWN, UNINITIALIZED, NULL, HEAP, RELEASED, TYPE_WIDTH_MISMATCH }

    private record Fact(String type, boolean pointer, State state, String family, BigInteger capacity) {
        Fact with(State next) { return new Fact(type, pointer, next, family, capacity); }
    }

    private record Call(String name, List<List<Token>> args) {}

    private LocalSafety() {}

    static void analyze(List<Token> tokens, Emitter emitter) {
        Map<String, Fact> facts = new HashMap<>();
        Map<String, Boolean> mutexes = new HashMap<>();
        int braceDepth = 0;
        int statement = -1;
        int parens = 0;
        for (int index = 0; index < tokens.size(); index++) {
            String symbol = tokens.get(index).getText();
            if (symbol.equals("{")) {
                if (braceDepth++ == 0 && index > 0 && text(tokens.get(index - 1), ")")) {
                    facts.clear();
                    mutexes.clear();
                    parens = 0;
                    statement = index + 1;
                } else {
                    statement = -1;
                }
            } else if (symbol.equals("}")) {
                braceDepth = Math.max(0, braceDepth - 1);
                statement = -1;
            } else if (statement >= 0) {
                if (symbol.equals("(")) parens++;
                else if (symbol.equals(")")) parens--;
                if (index - statement > MAX_STATEMENT_TOKENS || parens < 0 || symbol.equals(":") || symbol.equals("?")) {
                    statement = -1;
                } else if (parens == 0 && symbol.equals(";")) {
                    statement = inspectStatement(tokens.subList(statement, index), facts, mutexes, emitter) ? index + 1 : -1;
                }
            }
        }
    }

    private static boolean inspectStatement(List<Token> tokens, Map<String, Fact> facts,
                                            Map<String, Boolean> mutexes, Emitter emitter) {
        if (tokens.isEmpty()) return true;
        String first = tokens.getFirst().getText();
        if (CONTROL.contains(first) || containsAdjacent(tokens, "&", "&") || containsAdjacent(tokens, "|", "|")) return false;
        Call call = directCall(tokens);
        if (call != null && RELEASES.containsKey(call.name())) {
            return processRelease(tokens.getFirst(), call, facts, emitter);
        }
        if (call != null && processMutex(tokens.getFirst(), call, mutexes, emitter)) return true;
        if (containsAdjacent(tokens, "+", "+") || containsAdjacent(tokens, "-", "-")) return false;

        int nameIndex = declarator(tokens);
        Token name = nameIndex < 0 ? tokens.getFirst() : tokens.get(nameIndex);
        Fact declaration = nameIndex < 0 ? null : declarationFact(tokens.subList(0, nameIndex));
        boolean assignment = declaration != null || (facts.containsKey(first) && assignmentAt(tokens, 1));
        if (declaration != null && facts.containsKey(name.getText())) return false;
        if (assignment) {
            int rhsStart = (nameIndex < 0 ? 0 : nameIndex) + 2;
            if (rhsStart > tokens.size()) {
                facts.put(name.getText(), declaration);
                return true;
            }
            List<Token> rhs = tokens.subList(rhsStart, tokens.size());
            List<Token> grouped = stripOuterParentheses(rhs);
            List<Token> expression = stripCast(grouped);
            Fact previous = declaration != null ? declaration : facts.get(first);
            if (previous.pointer() && expression.size() == 2 && text(expression.getFirst(), "&")) {
                Fact origin = facts.remove(expression.getLast().getText());
                int originWidth = origin == null || origin.pointer() ? 0 : fixedWidth(origin.type());
                boolean mismatch = expression != grouped && originWidth > 0 && fixedWidth(previous.type()) > originWidth;
                facts.put(name.getText(), previous.with(mismatch ? State.TYPE_WIDTH_MISMATCH : State.UNKNOWN));
                return true;
            }
            if (hasAssignment(rhs)) return false;
            Call rhsCall = directCall(expression);
            if (rhsCall == null || !ALLOCATORS.contains(rhsCall.name())) {
                if (containsCall(rhs) || containsAddressOfTracked(rhs, facts)) return false;
                inspectUses(rhs, facts, emitter);
            } else if (rhsCall.args().stream().anyMatch(arg -> containsCall(arg) || containsAddressOfTracked(arg, facts))) {
                return false;
            }
            inspectIntegerRange(name, previous, rhs, emitter);
            facts.put(name.getText(), assignedFact(previous, expression, rhsCall));
        } else {
            if (containsCall(tokens) || containsAddressOfTracked(tokens, facts)) return false;
            inspectUses(tokens, facts, emitter);
            if (tokens.size() > 2 && facts.containsKey(first) && text(tokens.get(2), "=") &&
                COMPOUND_ASSIGNMENT.contains(tokens.get(1).getText())) {
                facts.put(first, facts.get(first).with(State.UNKNOWN));
            }
        }
        return !first.equals("return");
    }

    private static int declarator(List<Token> tokens) {
        int index = 0;
        while (index < tokens.size() && (isTypeWord(tokens.get(index)) || fixedWidth(tokens.get(index).getText()) > 0
            || text(tokens.get(index), "const"))) index++;
        if (index == 0 || index == tokens.size()) return -1;
        if (text(tokens.get(index), "*")) index++;
        if (index == tokens.size() || !isIdentifier(tokens.get(index))) return -1;
        return index + 1 == tokens.size() || assignmentAt(tokens, index + 1) ? index : -1;
    }

    private static Fact declarationFact(List<Token> prefix) {
        boolean pointer = text(prefix.getLast(), "*");
        String type = String.join(" ", prefix.stream().map(Token::getText)
            .filter(value -> !value.equals("*") && !value.equals("const")).toList());
        return new Fact(type, pointer, State.UNINITIALIZED, "", null);
    }

    private static Fact assignedFact(Fact previous, List<Token> expression, Call call) {
        if (!previous.pointer()) return previous.with(State.UNKNOWN);
        if ((expression.size() == 1 && text(expression.getFirst(), "NULL")) || integer(expression).filter(n -> n.signum() == 0).isPresent()) {
            return previous.with(State.NULL);
        }
        if (call == null || !ALLOCATORS.contains(call.name())) return previous.with(State.UNKNOWN);
        String family = call.name().equals("_aligned_malloc") ? "aligned-heap" : "c-heap";
        return new Fact(previous.type(), true, State.HEAP, family, allocationBytes(call));
    }

    private static BigInteger allocationBytes(Call call) {
        var args = call.args();
        if (args.isEmpty()) return null;
        BigInteger first = integer(args.getFirst()).orElse(null);
        if (call.name().equals("malloc")) return positive(first);
        if (args.size() < 2) return null;
        BigInteger second = integer(args.get(1)).orElse(null);
        if (call.name().equals("aligned_alloc")) return positive(second);
        if (call.name().equals("_aligned_malloc")) return positive(first);
        if (positive(first) == null || positive(second) == null) return null;
        return positive(first.multiply(second));
    }

    private static BigInteger positive(BigInteger value) {
        return value != null && value.signum() > 0 && value.bitLength() <= 63 ? value : null;
    }

    private static boolean processRelease(Token location, Call call, Map<String, Fact> facts, Emitter emitter) {
        if (call.args().size() != 1) return false;
        List<Token> argument = stripCast(call.args().getFirst());
        if (argument.size() != 1) return false;
        String name = argument.getFirst().getText();
        Fact item = facts.get(name);
        if (item == null) return !isIdentifier(argument.getFirst()) || name.equals("NULL");
        if (item.state() == State.UNINITIALIZED) {
            emit(emitter, argument.getFirst(), UNINITIALIZED, "CWE-457", "Release uses an uninitialized local value",
                "Initialize the pointer and release it only after a successful allocation.", name);
        } else if (item.state() == State.RELEASED) {
            emit(emitter, location, DOUBLE_FREE, "CWE-415", "Potential repeated release of a local allocation",
                "Release each allocation once and reset the owning pointer when ownership ends.", name);
        } else if (item.state() == State.HEAP) {
            if (item.family().equals(RELEASES.get(call.name()))) {
                facts.put(name, item.with(State.RELEASED));
            } else {
                emit(emitter, location, WRONG_DEALLOCATOR, "CWE-762", "Release function differs from the allocation family",
                    "Pair the allocator with its documented release function.", name);
                facts.put(name, item.with(State.UNKNOWN));
            }
        }
        return true;
    }

    private static void inspectUses(List<Token> tokens, Map<String, Fact> facts, Emitter emitter) {
        if (tokens.stream().anyMatch(token -> text(token, "sizeof") || text(token, "_Alignof"))) return;
        for (int index = 0; index < tokens.size(); index++) {
            Token token = tokens.get(index);
            String name = token.getText();
            Fact item = facts.get(name);
            if (item == null || isAddressOrMember(tokens, index)) continue;
            int close = is(tokens, index + 1, "[") ? matching(tokens, index + 1, "[", "]") : -1;
            boolean access = close >= 0 || isIndirect(tokens, index);
            if (item.state() == State.UNINITIALIZED) {
                emit(emitter, token, UNINITIALIZED, "CWE-457", "Read of an uninitialized local value",
                    "Initialize the local value before its first read.", name);
            } else if (access && item.state() == State.NULL) {
                emit(emitter, token, NULL_DEREF, "CWE-476", "Dereference of a known null local pointer",
                    "Use valid storage and check the pointer before dereferencing it.", name);
            } else if (access && item.state() == State.RELEASED) {
                emit(emitter, token, USE_AFTER_FREE, "CWE-416", "Access after releasing a local allocation",
                    "Move the access before release or preserve ownership until the final access.", name);
            } else if (access && item.state() == State.TYPE_WIDTH_MISMATCH) {
                emit(emitter, token, TYPE_MISMATCH, "CWE-843", "Access type exceeds the known local object width",
                    "Use a compatible pointer type or convert the value explicitly before access.", name);
            } else if (close >= 0 && item.state() == State.HEAP && item.capacity() != null && BYTE_TYPES.contains(item.type())) {
                var offset = integer(tokens.subList(index + 2, close));
                if (offset.isPresent() && (offset.get().signum() < 0 || offset.get().compareTo(item.capacity()) >= 0)) {
                    boolean write = isWriteAccess(tokens, close);
                    emit(emitter, token, write ? HEAP_WRITE : HEAP_READ, write ? "CWE-787" : "CWE-125",
                        write ? "Write outside a locally allocated byte buffer" : "Read outside a locally allocated byte buffer",
                        "Validate the index against the allocated capacity before access.", name);
                }
            }
        }
    }

    private static void inspectIntegerRange(Token name, Fact fact, List<Token> tokens, Emitter emitter) {
        int width = fixedWidth(fact.type());
        if (width == 0 || fact.pointer() || !emitter.enabled(INTEGER_RANGE)) return;
        List<Token> parts = stripOuterParentheses(tokens);
        if (parts.size() != 3) return;
        var left = integer(parts.subList(0, 1));
        var right = integer(parts.subList(2, 3));
        if (left.isEmpty() || right.isEmpty()) return;
        BigInteger value = switch (parts.get(1).getText()) {
            case "+" -> left.get().add(right.get());
            case "-" -> left.get().subtract(right.get());
            case "*" -> left.get().multiply(right.get());
            default -> null;
        };
        if (value == null) return;
        boolean unsigned = fact.type().startsWith("u");
        BigInteger limit = BigInteger.ONE.shiftLeft(width - (unsigned ? 0 : 1));
        BigInteger minimum = unsigned ? BigInteger.ZERO : limit.negate();
        if (value.compareTo(minimum) < 0 || value.compareTo(limit) >= 0) {
            emit(emitter, name, INTEGER_RANGE, "CWE-190", "Arithmetic result exceeds the declared integer range",
                "Check the arithmetic range before storing into the fixed-width variable.", name.getText());
        }
    }

    private static int fixedWidth(String type) {
        return switch (type) {
            case "uint8_t", "int8_t" -> 8;
            case "uint16_t", "int16_t" -> 16;
            case "uint32_t", "int32_t" -> 32;
            case "uint64_t", "int64_t" -> 64;
            default -> 0;
        };
    }

    private static boolean processMutex(Token location, Call call, Map<String, Boolean> mutexes, Emitter emitter) {
        String function = call.name();
        if (!MUTEX_APIS.contains(function) || call.args().isEmpty()) return false;
        List<Token> target = call.args().getFirst();
        if (target.size() != 2 || !text(target.getFirst(), "&") || !isIdentifier(target.getLast())) return false;
        String name = target.getLast().getText();
        if (function.equals("mtx_init")) {
            if (call.args().size() == 2 && call.args().get(1).size() == 1 && text(call.args().get(1).getFirst(), "mtx_plain")) {
                mutexes.put(name, false);
            } else {
                mutexes.remove(name);
            }
        } else if (function.equals("mtx_destroy")) {
            mutexes.remove(name);
        } else if (mutexes.containsKey(name)) {
            if (function.equals("mtx_lock") && mutexes.get(name)) {
                emit(emitter, location, MUTEX_REACQUIRE, "CWE-833", "Potential repeated acquisition of a non-recursive mutex",
                    "Check lock results and release the mutex before another acquisition on the same path.", name);
            }
            mutexes.put(name, function.equals("mtx_lock"));
        }
        return true;
    }

    private static Call directCall(List<Token> tokens) {
        if (!isIdentifier(tokens.isEmpty() ? null : tokens.getFirst()) || !is(tokens, 1, "(") ||
            matching(tokens, 1, "(", ")") != tokens.size() - 1) return null;
        return new Call(tokens.getFirst().getText(), splitArguments(tokens, 2, tokens.size() - 1));
    }

    private static List<Token> stripCast(List<Token> input) {
        List<Token> tokens = stripOuterParentheses(input);
        if (!is(tokens, 0, "(")) return tokens;
        int close = matching(tokens, 0, "(", ")");
        if (close < 2 || close == tokens.size() - 1 || !is(tokens, close - 1, "*")) return tokens;
        for (Token token : tokens.subList(1, close - 1)) {
            if (!isTypeWord(token) && fixedWidth(token.getText()) == 0 && !text(token, "const")) return tokens;
        }
        return stripOuterParentheses(tokens.subList(close + 1, tokens.size()));
    }

    private static boolean containsCall(List<Token> tokens) {
        for (int index = 0; index + 1 < tokens.size(); index++) {
            Token token = tokens.get(index);
            if (isIdentifier(token) && !NON_CALL_IDENTIFIERS.contains(token.getText()) && is(tokens, index + 1, "(")) return true;
        }
        return false;
    }

    private static boolean containsAddressOfTracked(List<Token> tokens, Map<String, Fact> facts) {
        for (int index = 1; index < tokens.size(); index++) {
            if (is(tokens, index - 1, "&") && facts.containsKey(tokens.get(index).getText())) return true;
        }
        return false;
    }

    private static boolean isAddressOrMember(List<Token> tokens, int index) {
        return is(tokens, index - 1, "&") || is(tokens, index - 1, ".") ||
            (is(tokens, index - 2, "-") && is(tokens, index - 1, ">"));
    }

    private static boolean isIndirect(List<Token> tokens, int index) {
        return (is(tokens, index + 1, "-") && is(tokens, index + 2, ">")) ||
            (is(tokens, index - 1, "*") && (index == 1 || UNARY_LEFT_CONTEXT.contains(tokens.get(index - 2).getText())));
    }

    private static boolean containsAdjacent(List<Token> tokens, String first, String second) {
        for (int index = 0; index + 1 < tokens.size(); index++) {
            if (is(tokens, index, first) && is(tokens, index + 1, second)) return true;
        }
        return false;
    }

    private static boolean assignmentAt(List<Token> tokens, int index) {
        return is(tokens, index, "=") && index + 1 < tokens.size() && !is(tokens, index + 1, "=");
    }

    private static boolean hasAssignment(List<Token> tokens) {
        for (int index = 0; index < tokens.size(); index++) {
            if (assignmentAt(tokens, index) && !is(tokens, index - 1, "=") && !is(tokens, index - 1, "!") &&
                !is(tokens, index - 1, "<") && !is(tokens, index - 1, ">")) return true;
        }
        return false;
    }

    private static boolean is(List<Token> tokens, int index, String expected) {
        return index >= 0 && index < tokens.size() && text(tokens.get(index), expected);
    }

    private static void emit(Emitter emitter, Token location, String rule, String cwe, String title,
                             String message, String symbol) {
        if (emitter.enabled(rule)) {
            emitter.emit(location, rule, RuleCatalog.rule(rule).severity(), cwe, title, message,
                Map.of("symbol", symbol, "analysisScope", "straight_line_local_pseudo_c"));
        }
    }
}
