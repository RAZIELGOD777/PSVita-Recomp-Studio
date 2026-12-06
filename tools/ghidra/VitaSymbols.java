// Pre-analysis: names the Vita import stubs / exports from symbols.tsv (vita_self2elf.py) and makes them functions.
//@category Vita
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.*;
import java.util.*;

public class VitaSymbols extends GhidraScript {
    @Override public void run() throws Exception {
        String path = getScriptArgs().length > 0 ? getScriptArgs()[0] : "symbols.tsv";
        // Vita code is Thumb-2: the whole executable block starts in Thumb mode (stubs are set back to ARM below)
        for (var b : currentProgram.getMemory().getBlocks()) if (b.isExecute()) setThumbRange(b.getStart(), b.getEnd(), true);
        int n = 0;
        for (String line : Files.readAllLines(Paths.get(path))) {
            String[] c = line.split("\t");
            if (c.length < 3) continue;
            long v = Long.decode(c[0]);
            Address a = toAddr(v & ~1L);
            if (currentProgram.getMemory().getBlock(a) == null) continue;
            try { createLabel(a, c[1], true, SourceType.IMPORTED); } catch (Exception e) { continue; }
            if (c[2].endsWith("_func") || c[2].equals("entry")) {
                // import stubs are ARM code; module_start and exports keep what their address says
                if (c[2].equals("import_func")) setThumb(a, false);
                disassemble(a);
                if (getFunctionAt(a) == null) createFunction(a, c[1]);
                else getFunctionAt(a).setName(c[1], SourceType.IMPORTED);
            }
            n++;
        }
        println("VitaSymbols: " + n + " symbols");
    }
    private void setThumbRange(Address s, Address e, boolean thumb) {
        try {
            var reg = currentProgram.getProgramContext().getRegister("TMode");
            if (reg != null) currentProgram.getProgramContext().setValue(reg, s, e, java.math.BigInteger.valueOf(thumb ? 1 : 0));
        } catch (Exception ex) { println("TMode: " + ex); }
    }
    private void setThumb(Address a, boolean thumb) {
        try {
            var reg = currentProgram.getProgramContext().getRegister("TMode");
            if (reg != null) currentProgram.getProgramContext().setValue(reg, a, a.add(15), java.math.BigInteger.valueOf(thumb ? 1 : 0));
        } catch (Exception e) { }
    }
}
