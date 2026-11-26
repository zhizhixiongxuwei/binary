package com.binaryscan.checker.c;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

final class GlobalLockOrderTest {
    private final CAnalyzer analyzer = new CAnalyzer();

    @Test
    void observesOnlyPairedGlobalLocksWhenRuleSelected() {
        String source = """
            void worker(void) {
                pthread_mutex_lock(&DAT_10000100);
                pthread_mutex_lock(&DAT_10000200);
                pthread_mutex_unlock(&DAT_10000200);
                pthread_mutex_unlock(&DAT_10000100);
            }
            """;
        assertEquals(List.of(new Models.LockOrder("pthread", "DAT_10000100", "DAT_10000200", "example.c", 2, 5, 3, 5)), observe(source));
        assertEquals(observe(source), observe(source.replace("(&DAT_", "((pthread_mutex_t *)&DAT_")));
        assertEquals(List.of(), analyzer.inspect(new Models.SourceFile("example.c", source), Set.of(LocalSafety.MUTEX_REACQUIRE)).lockOrders());
        assertEquals(List.of(), observe(source.replace("pthread_mutex_unlock(&DAT_10000100);", "")));
        assertEquals(List.of(), observe(source.replace("pthread_mutex_lock(&DAT_10000200);", "if (guard) pthread_mutex_lock(&DAT_10000200);")));
        assertEquals(List.of(), observe(source.replace("void worker(void)", "void worker(void *DAT_10000100)")));
        assertEquals(List.of(), observe(source.replace("    pthread_mutex_lock(&DAT_10000200);", "    callback(); pthread_mutex_lock(&DAT_10000200);")));
    }

    private List<Models.LockOrder> observe(String source) {
        return analyzer.inspect(new Models.SourceFile("example.c", source), Set.of(GlobalLockOrder.RULE_ID)).lockOrders();
    }
}
