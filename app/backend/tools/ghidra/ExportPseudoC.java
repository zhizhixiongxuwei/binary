// Ghidra headless post-script arguments: <output-dir> <max-functions> <max-bytes>
// [<profile-jsonl-path> <max-profile-bytes>]
// Interactive run exports the selection or the function under the cursor.

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.util.exception.CancelledException;

public final class ExportPseudoC extends GhidraScript {
    private static final int PROFILE_MAX_BLOCKS = 512;
    private static final int PROFILE_MAX_INSTRUCTIONS = 4096;
    private static final int PROFILE_MAX_SUCCESSORS = 32;
    private static final int PROFILE_MAX_BLOCK_REFERENCES = 256;
    private static final int PROFILE_SUMMARY_BYTES = 512;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0 || args.length == 1) {
            Path destination = args.length == 0
                ? askFile("Export BinaryScan comparison snippet", "Export").toPath()
                : Path.of(args[0]).toAbsolutePath().normalize();
            exportComparisonSnippet(destination);
            return;
        }
        if (args.length != 3 && args.length != 5) {
            throw new IllegalArgumentException("expected output-dir, max-functions, max-bytes and optional profile path and limit");
        }
        Path output = Path.of(args[0]).toAbsolutePath().normalize();
        int maxFunctions = Integer.parseInt(args[1]);
        long maxBytes = Long.parseLong(args[2]);
        if (maxFunctions <= 0 || maxBytes <= 0) {
            throw new IllegalArgumentException("output limits must be positive");
        }
        Files.createDirectories(output);

        List<Function> functions = new ArrayList<>();
        boolean functionLimit = false;
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            if (function.isExternal()) {
                continue;
            }
            if (functions.size() >= maxFunctions) {
                functionLimit = true;
				println("BINARYSCAN_DIAGNOSTIC function count exceeded output limit " + maxFunctions);
                break;
            }
            functions.add(function);
        }
        functions.sort(Comparator.comparing(item -> item.getEntryPoint().toString()));

        boolean partial = functionLimit;
        long written = 0;
        int ordinal = 0;
		int processed = 0;
		println("BINARYSCAN_PROGRESS decompiling 0 " + functions.size() + " functions");
        DecompInterface decompiler = new DecompInterface();
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("Ghidra decompiler cannot open the imported program");
        }
        try {
            for (Function function : functions) {
                monitor.checkCancelled();
                DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
				processed++;
				println("BINARYSCAN_PROGRESS decompiling " + processed + " " + functions.size() + " functions");
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                    partial = true;
					println("BINARYSCAN_DIAGNOSTIC function " + function.getEntryPoint() + " failed: " + result.getErrorMessage());
                    continue;
                }
                byte[] source = result.getDecompiledFunction().getC().getBytes(StandardCharsets.UTF_8);
                if (source.length > maxBytes - written) {
                    partial = true;
					println("BINARYSCAN_DIAGNOSTIC source output exceeded byte limit " + maxBytes);
                    break;
                }
                String address = function.getEntryPoint().toString().replaceAll("[^A-Za-z0-9_-]", "_");
                Path destination = output.resolve(String.format("%05d_%s.c", ordinal, address));
                Files.write(destination, source);
                written += source.length;
                ordinal++;
            }
        } finally {
            decompiler.dispose();
        }
        if (partial) {
            Files.writeString(output.resolve(".binaryscan-partial"), "partial\n", StandardCharsets.UTF_8);
        }
        if (ordinal == 0) {
            throw new IllegalStateException("Ghidra produced no decompiled functions");
        }
        if (args.length == 5) {
            Path profile = Path.of(args[3]).toAbsolutePath().normalize();
            try {
                exportProfile(profile, Long.parseLong(args[4]), functions, functionLimit);
            } catch (IOException | RuntimeException failure) {
                println("BINARYSCAN_DIAGNOSTIC native profile unavailable: " + failure.getMessage());
                try {
                    Files.deleteIfExists(profile);
                } catch (IOException cleanup) {
                    println("BINARYSCAN_DIAGNOSTIC could not remove incomplete native profile: " + cleanup.getMessage());
                }
            }
        }
    }

    private void exportProfile(Path path, long limit, List<Function> functions, boolean functionLimit)
            throws IOException, CancelledException {
        byte[] headerLine = line(profileHeader());
        if (limit <= headerLine.length + PROFILE_SUMMARY_BYTES) {
            throw new IllegalArgumentException("native profile byte limit is too small");
        }

        Set<String> diagnostics = new LinkedHashSet<>();
        if (functionLimit) {
            diagnostics.add("function_limit");
        }
        BasicBlockModel blocks = new BasicBlockModel(currentProgram);
        try (OutputStream stream = new BufferedOutputStream(Files.newOutputStream(path))) {
            stream.write(headerLine);
            long remaining = limit - headerLine.length - PROFILE_SUMMARY_BYTES;
            int count = 0;
            for (Function function : functions) {
                monitor.checkCancelled();
                JsonObject record = profileFunction(function, blocks);
                byte[] data = line(record);
                if (data.length > remaining) {
                    diagnostics.add("output_limit");
                    break;
                }
                if (record.get("partial").getAsBoolean()) {
                    diagnostics.add("function_detail_incomplete");
                }
                stream.write(data);
                remaining -= data.length;
                count++;
            }
            JsonObject summary = entry("summary");
            summary.addProperty("functionCount", count);
            summary.addProperty("partial", !diagnostics.isEmpty());
            JsonArray reasons = new JsonArray();
            diagnostics.forEach(reasons::add);
            summary.add("diagnostics", reasons);
            stream.write(line(summary));
        }
        if (!diagnostics.isEmpty()) {
            println("BINARYSCAN_DIAGNOSTIC native profile partial: " + String.join(", ", diagnostics));
        }
    }

    private void exportComparisonSnippet(Path path) throws IOException, CancelledException {
        JsonObject function;
        if (currentSelection != null && !currentSelection.isEmpty()) {
            String entryAddress = currentSelection.getMinAddress().toString();
            var listing = currentProgram.getListing().getInstructions(currentSelection, true);
            JsonArray instructions = new JsonArray();
            while (listing.hasNext() && instructions.size() < PROFILE_MAX_INSTRUCTIONS) {
                monitor.checkCancelled();
                instructions.add(instructionRecord(listing.next()));
            }
            if (instructions.size() < 3) {
                throw new IllegalArgumentException("select at least three decoded instructions");
            }
            JsonObject block = new JsonObject();
            block.addProperty("start", entryAddress);
            block.add("successors", new JsonArray());
            block.add("instructions", instructions);
            JsonArray blocks = new JsonArray();
            blocks.add(block);
            function = entry("function");
            function.addProperty("entry", entryAddress);
            function.addProperty("name", "Ghidra selection");
            function.addProperty("partial", listing.hasNext());
            function.add("blocks", blocks);
        } else {
            Function selected = currentAddress == null ? null : getFunctionContaining(currentAddress);
            if (selected == null && isRunningHeadless()) {
                var functions = currentProgram.getFunctionManager().getFunctions(true);
                if (functions.hasNext()) {
                    selected = functions.next();
                }
            }
            if (selected == null) {
                throw new IllegalArgumentException("select instructions or move the cursor inside a function");
            }
            function = profileFunction(selected, new BasicBlockModel(currentProgram));
        }
        JsonObject summary = entry("summary");
        summary.addProperty("functionCount", 1);
        boolean partial = function.get("partial").getAsBoolean();
        summary.addProperty("partial", partial);
        JsonArray diagnostics = new JsonArray();
        if (partial) {
            diagnostics.add("function_detail_incomplete");
        }
        summary.add("diagnostics", diagnostics);
        try (OutputStream stream = Files.newOutputStream(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            stream.write(line(profileHeader()));
            stream.write(line(function));
            stream.write(line(summary));
        }
        println("BinaryScan comparison snippet written to " + path);
    }

    private JsonObject profileHeader() {
        JsonObject header = entry("header");
        header.addProperty("version", "native-profile-v1");
        header.addProperty("languageId", currentProgram.getLanguageID().toString());
        header.addProperty("compilerSpecId", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        header.addProperty("imageBase", currentProgram.getImageBase().toString());
        return header;
    }

    private static JsonObject instructionRecord(Instruction instruction) {
        JsonObject record = new JsonObject();
        record.addProperty("address", instruction.getAddress().toString());
        record.addProperty("mnemonic", instruction.getMnemonicString());
        record.addProperty("length", instruction.getLength());
        return record;
    }

    private JsonObject profileFunction(Function function, BasicBlockModel model) throws CancelledException {
        JsonObject functionRecord = entry("function");
        functionRecord.addProperty("entry", function.getEntryPoint().toString());
        functionRecord.addProperty("name", function.getName());
        JsonArray blocks = new JsonArray();
        int instructionCount = 0;
        boolean partial = false;
        var blockIterator = model.getCodeBlocksContaining(function.getBody(), monitor);
        while (blockIterator.hasNext()) {
            monitor.checkCancelled();
            if (blocks.size() >= PROFILE_MAX_BLOCKS || instructionCount >= PROFILE_MAX_INSTRUCTIONS) {
                partial = true;
                break;
            }
            CodeBlock block = blockIterator.next();
            JsonObject blockRecord = new JsonObject();
            blockRecord.addProperty("start", block.getFirstStartAddress().toString());
            JsonArray successors = new JsonArray();
            Set<Address> targets = new LinkedHashSet<>();
            var destinations = block.getDestinations(monitor);
            int referenceCount = 0;
            while (destinations.hasNext()) {
                if (referenceCount++ >= PROFILE_MAX_BLOCK_REFERENCES) {
                    partial = true;
                    break;
                }
                var reference = destinations.next();
                Address target = reference.getDestinationAddress();
                if (reference.getFlowType().isCall() || target == null || !function.getBody().contains(target)) {
                    continue;
                }
                if (targets.add(target)) {
                    if (successors.size() >= PROFILE_MAX_SUCCESSORS) {
                        partial = true;
                        break;
                    }
                    successors.add(target.toString());
                }
            }
            JsonArray instructions = new JsonArray();
            var listing = currentProgram.getListing().getInstructions(block.intersect(function.getBody()), true);
            while (listing.hasNext()) {
                if (instructionCount >= PROFILE_MAX_INSTRUCTIONS) {
                    partial = true;
                    break;
                }
                instructions.add(instructionRecord(listing.next()));
                instructionCount++;
            }
            blockRecord.add("successors", successors);
            blockRecord.add("instructions", instructions);
            blocks.add(blockRecord);
        }
        functionRecord.add("blocks", blocks);
        functionRecord.addProperty("partial", partial || instructionCount == 0);
        return functionRecord;
    }

    private static JsonObject entry(String type) {
        JsonObject record = new JsonObject();
        record.addProperty("type", type);
        return record;
    }

    private static byte[] line(JsonObject record) {
        return (record + "\n").getBytes(StandardCharsets.UTF_8);
    }
}
