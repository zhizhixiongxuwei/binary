package com.binaryscan.checker.c;

import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;

final class LocalSafetyTest {
    @Test
    void reportsSeparatelySelectableFindingsOnExplicitLocalFacts() {
        String source = """
            char heap(void) {
                unsigned char *buffer = (unsigned char *)malloc(4);
                buffer[4] = 1;
                return buffer[5];
            }
            int nullable(void) {
                int *pointer = (int *)0;
                return *pointer;
            }
            int uninitialized(void) {
                int count;
                return count;
            }
            char released(void) {
                char *buffer = calloc(4, 2);
                free(buffer);
                free(buffer);
                return buffer[0];
            }
            void mismatched(void) {
                char *buffer = _aligned_malloc(16, 8);
                free(buffer);
            }
            uint32_t arithmetic(void) {
                uint32_t value = 4294967295U + 1U;
                return value;
            }
            uint32_t wrong_width(void) {
                uint16_t number = 1;
                uint32_t *pointer = (uint32_t *)&number;
                return *pointer;
            }
            void locked(void) {
                mtx_t mutex;
                mtx_init(&mutex, mtx_plain);
                mtx_lock(&mutex);
                mtx_lock(&mutex);
            }
            """;
        assertEquals(LocalSafety.RULE_IDS, ruleIds(source, LocalSafety.RULE_IDS));
        for (String rule : LocalSafety.RULE_IDS) {
            assertEquals(Set.of(rule), ruleIds(source, Set.of(rule)), rule);
        }
    }

    @Test
    void avoidsAssertionsAfterBranchesEscapesAndReassignment() {
        String source = """
            int known(int branch) {
                unsigned char *buffer = malloc(4);
                buffer[3] = 1;
                free(buffer);
                buffer = NULL;
                free(buffer);
                buffer = malloc(4);
                return buffer[3];
            }
            int guarded(int branch) {
                char *buffer = malloc(4);
                if (!branch) free(buffer);
                return buffer[0];
            }
            int aliased(void) {
                int count;
                int *alias = &count;
                *alias = 1;
                return count;
            }
            int reset(void) {
                int *pointer = 0;
                pointer = unresolved();
                return *pointer;
            }
            unsigned char inspect_representation(void) {
                uint32_t number = 1;
                unsigned char *pointer = (unsigned char *)&number;
                return pointer[0];
            }
            void allocated(void) {
                char *buffer = _aligned_malloc(16, 8);
                _aligned_free(buffer);
            }
            void unlocked(void) {
                mtx_t mutex;
                mtx_init(&mutex, mtx_plain);
                mtx_lock(&mutex);
                mtx_unlock(&mutex);
                mtx_lock(&mutex);
            }
            void recursive(void) {
                mtx_t mutex;
                mtx_init(&mutex, mtx_recursive);
                mtx_lock(&mutex);
                mtx_lock(&mutex);
            }
            """;
        assertEquals(Set.of(), ruleIds(source, LocalSafety.RULE_IDS));
    }

    @Test
    void recognizesEqualityAsAReadAndDoesNotAssertUnknownBoundsOrNullRelease() {
        String source = """
            int sample(int capacity) {
                int known[4];
                int unknown[capacity];
                free(0);
                return known[4] == unknown[0];
            }
            """;
        assertEquals(Set.of("cwe-125-oob-read"), ruleIds(source, CAnalyzer.RULE_IDS));
    }

    private static Set<String> ruleIds(String source, Set<String> enabled) {
        return new CAnalyzer().analyze(new Models.SourceFile("test.c", source), enabled).stream()
            .map(Models.Finding::ruleId).collect(Collectors.toSet());
    }
}
