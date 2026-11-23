package com.binaryscan.checker.java;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.asm.ClassWriter;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.asm.Opcodes.*;

class ImpactMethodTargetTest {
    @TempDir Path temp;

    @Test
    void bothEnginesMatchOnlyTheRequestedOverloadAndOrigin() throws Exception {
        var library = new ClassWriter(0);
        library.visit(V1_8, ACC_PUBLIC, "sample/Library", null, "java/lang/Object", null);
        for (String descriptor : List.of("()V", "(I)V")) {
            var method = library.visitMethod(ACC_PUBLIC | ACC_STATIC, "process", descriptor, null, null);
            method.visitCode();
            method.visitInsn(RETURN);
            method.visitMaxs(0, descriptor.equals("()V") ? 0 : 1);
            method.visitEnd();
        }
        library.visitEnd();
        byte[] dependency = zip(Map.of("sample/Library.class", library.toByteArray()));

        var mainClass = new ClassWriter(0);
        mainClass.visit(V1_8, ACC_PUBLIC, "sample/Main", null, "java/lang/Object", null);
        var main = mainClass.visitMethod(ACC_PUBLIC | ACC_STATIC, "main", "([Ljava/lang/String;)V", null, null);
        main.visitCode();
        main.visitInsn(ICONST_0);
        main.visitMethodInsn(INVOKESTATIC, "sample/Library", "process", "(I)V", false);
        main.visitInsn(RETURN);
        main.visitMaxs(1, 1);
        main.visitEnd();
        mainClass.visitEnd();

        for (String layout : List.of("", "BOOT-INF/", "WEB-INF/")) {
            String classes = layout.isEmpty() ? "" : layout + "classes/";
            String path = layout + "lib/library.jar";
            byte[] archive = zip(Map.of(classes + "sample/Main.class", mainClass.toByteArray(), path, dependency));
            Files.write(temp.resolve("input-0.jar"), archive);
            String sha = ImpactGraph.sha(archive);
            String origin = "sample.jar!/" + path;
            var targets = List.of(
                target("a", origin, "(I)V"), target("b", origin, "()V"),
                target("c", origin, "(J)V"), target("d", "sample.jar!/other/library.jar", "(I)V")
            );
            String view = null;
            for (String engine : List.of(ImpactGraph.VERSION, SootUpImpact.VERSION)) {
                var request = new ImpactGraph.Request("java-impact-v2", sha, 8, "java", List.of(),
                    List.of(new ImpactGraph.Input(sha, "sample.jar", archive.length)), targets, engine);
                var response = new ImpactGraph(request).analyze(temp);
                assertEquals("reachable", response.results().get("a".repeat(64)).state(), engine + " " + layout);
                assertEquals(List.of("sample/Main#main([Ljava/lang/String;)V", "sample/Library#process(I)V"),
                    response.results().get("a".repeat(64)).path());
                assertEquals("sample/Library#process(I)V", response.results().get("a".repeat(64)).matchedTarget());
                assertEquals("not_reachable", response.results().get("b".repeat(64)).state(), engine + " " + response.diagnostics());
                assertEquals("unknown", response.results().get("c".repeat(64)).state());
                assertEquals("unknown", response.results().get("d".repeat(64)).state());
                if (view == null) view = response.viewDigest();
                else assertEquals(view, response.viewDigest());
            }
        }
    }

    private static ImpactGraph.Target target(String character, String path, String descriptor) {
        return new ImpactGraph.Target(character.repeat(64), path, "test", List.of(),
            List.of(new ImpactGraph.MethodTarget("sample/Library", "process", descriptor)));
    }

    private static byte[] zip(Map<String, byte[]> entries) throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var archive = new ZipOutputStream(bytes)) {
            for (var entry : entries.entrySet()) {
                archive.putNextEntry(new ZipEntry(entry.getKey()));
                archive.write(entry.getValue());
                archive.closeEntry();
            }
        }
        return bytes.toByteArray();
    }
}
