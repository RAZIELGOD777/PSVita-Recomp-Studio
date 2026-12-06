// Post-analysis: decompiles every function to C++-style source files.
//   out/src/<NNN>.cpp (500 functions each), out/functions.tsv (address, name, size, file), out/game.h
//@category Vita
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class VitaDecompileAll extends GhidraScript {
    @Override public void run() throws Exception {
        String outDir = getScriptArgs().length > 0 ? getScriptArgs()[0] : "out";
        Path src = Paths.get(outDir, "src"); Files.createDirectories(src);
        DecompInterface di = new DecompInterface();
        DecompileOptions opt = new DecompileOptions();
        di.setOptions(opt); di.toggleCCode(true); di.toggleSyntaxTree(false);
        di.openProgram(currentProgram);
        List<Function> fs = new ArrayList<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) if (!f.isThunk() || true) fs.add(f);
        PrintWriter idx = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, "functions.tsv")));
        PrintWriter hdr = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, "game.h")));
        hdr.println("// Call of Duty: Black Ops Declassified (PCSB00213) - decompiled with Ghidra. Function prototypes.");
        hdr.println("#pragma once\n#include \"ghidra_types.h\"\n");
        int per = 500, done = 0, failed = 0; PrintWriter cur = null; String curName = null;
        for (int i = 0; i < fs.size(); i++) {
            if (monitor.isCancelled()) break;
            if (i % per == 0) {
                if (cur != null) cur.close();
                curName = String.format("%03d.cpp", i / per);
                cur = new PrintWriter(Files.newBufferedWriter(src.resolve(curName)));
                cur.println("// Decompiled with Ghidra from eboot.bin (GameNGP). Not original source: names are\n// Ghidra's (FUN_<address>) except Vita system functions, which come from the vitasdk NID database.");
                cur.println("#include \"../game.h\"\n");
            }
            Function f = fs.get(i);
            DecompileResults r = di.decompileFunction(f, 60, monitor);
            String body = null;
            if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
                body = r.getDecompiledFunction().getC();
                String sig = r.getDecompiledFunction().getSignature();
                if (sig != null) hdr.println(sig);
            } else failed++;
            cur.println("// " + f.getEntryPoint() + "  " + f.getName() + "  (" + f.getBody().getNumAddresses() + " bytes)");
            cur.println(body != null ? body : "// decompile failed: " + (r != null ? r.getErrorMessage() : "?") + "\n");
            idx.println(f.getEntryPoint() + "\t" + f.getName() + "\t" + f.getBody().getNumAddresses() + "\tsrc/" + curName);
            done++;
            if (done % 2000 == 0) println("VitaDecompileAll: " + done + "/" + fs.size());
        }
        if (cur != null) cur.close();
        idx.close(); hdr.close(); di.dispose();
        println("VitaDecompileAll: " + done + " functions, " + failed + " failed");
    }
}
