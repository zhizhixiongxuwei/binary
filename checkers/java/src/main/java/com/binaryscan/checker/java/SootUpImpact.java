package com.binaryscan.checker.java;

import org.springframework.asm.Type;
import sootup.callgraph.CallGraph;
import sootup.callgraph.ClassHierarchyAnalysisAlgorithm;
import sootup.callgraph.scope.CallResolver;
import sootup.core.model.SourceType;
import sootup.core.signatures.MethodSignature;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.views.JavaView;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/** Runs CHA on the effective archive already validated and selected by ImpactGraph. */
final class SootUpImpact {
    static final String VERSION = "sootup-cha-v3.0.1";

    private final JavaView view;
    private final CallGraph graph;

    SootUpImpact(Path archive, List<ImpactGraph.Method> roots) {
        view = new JavaView(new JavaClassPathAnalysisInputLocation(archive.toString(), SourceType.Application));
        graph = new ClassHierarchyAnalysisAlgorithm(view, CallResolver.all())
            .initialize(roots.stream().map(this::signature).toList());
    }

    int edgeCount() {
        return graph.callCount();
    }

    Set<String> targets(ImpactGraph.Method method) {
        MethodSignature source = signature(method);
        if (!graph.containsMethod(source)) return Set.of();
        var targets = new TreeSet<String>();
        for (MethodSignature target : graph.callTargetsFrom(source)) {
            String arguments = target.getParameterTypes().stream()
                .map(type -> descriptor(type.toString()))
                .collect(Collectors.joining());
            targets.add(target.getDeclClassType().getFullyQualifiedName().replace('.', '/') + "#"
                + target.getName() + "(" + arguments + ")" + descriptor(target.getType().toString()));
        }
        return targets;
    }

    private MethodSignature signature(ImpactGraph.Method method) {
        Type type = Type.getMethodType(method.descriptor);
        var factory = view.getIdentifierFactory();
        return factory.getMethodSignature(factory.getClassType(method.owner.replace('/', '.')), method.name,
            type.getReturnType().getClassName(), Arrays.stream(type.getArgumentTypes()).map(Type::getClassName).toList());
    }

    private static String descriptor(String type) {
        var arrays = new StringBuilder();
        while (type.endsWith("[]")) {
            arrays.append('[');
            type = type.substring(0, type.length() - 2);
        }
        return arrays.append(switch (type) {
            case "void" -> "V";
            case "boolean" -> "Z";
            case "char" -> "C";
            case "byte" -> "B";
            case "short" -> "S";
            case "int" -> "I";
            case "long" -> "J";
            case "float" -> "F";
            case "double" -> "D";
            default -> "L" + type.replace('.', '/') + ";";
        }).toString();
    }
}
