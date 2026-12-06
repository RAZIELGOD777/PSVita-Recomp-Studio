// Adds functions at the addresses the game ran on the CPU emulator (misses.txt from a play
// session), so the next p-code export recompiles them too.
//@category Vita
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import java.nio.file.*;

public class VitaAddSeeds extends GhidraScript {
    @Override public void run() throws Exception {
        String path = getScriptArgs().length > 0 ? getScriptArgs()[0] : "misses.txt";
        if (!Files.exists(Paths.get(path))) { println("VitaAddSeeds: no " + path); return; }
        var tmode = currentProgram.getProgramContext().getRegister("TMode");
        int added = 0, had = 0, bad = 0;
        for (String line : Files.readAllLines(Paths.get(path))) {
            line = line.trim();
            if (line.isEmpty()) continue;
            long v = Long.decode(line.split("\\s+")[0]);
            Address a = toAddr(v & ~1L);
            if (currentProgram.getMemory().getBlock(a) == null || !currentProgram.getMemory().getBlock(a).isExecute()) { bad++; continue; }
            if (getFunctionAt(a) != null) {
                // decoded in the wrong mode (ARM for Thumb or the reverse): decode it again
                var cur = tmode == null ? null : currentProgram.getProgramContext().getValue(tmode, a, false);
                if (cur == null || cur.longValue() == (v & 1) || line.indexOf("!") < 0) { had++; continue; }
                try {
                    // only the run of wrong-mode instructions from here, up to the next function
                    var fn = getFunctionAt(a);
                    Address end = a;
                    for (var ins = getInstructionAt(a); ins != null && end.subtract(a) < 4096; ins = getInstructionAt(end)) {
                        var m = currentProgram.getProgramContext().getValue(tmode, ins.getMinAddress(), false);
                        if (!ins.getMinAddress().equals(a) && getFunctionAt(ins.getMinAddress()) != null) break;
                        if (m != null && m.longValue() == (v & 1)) break;
                        end = ins.getMaxAddress().add(1);
                    }
                    removeFunction(fn);
                    if (end.compareTo(a) > 0) clearListing(a, end.subtract(1));
                } catch (Exception e) { bad++; continue; }
            }
            try {
                // code Ghidra already decoded keeps its mode; new code gets the mode the address says
                if (getInstructionAt(a) == null) {
                    if (tmode != null) currentProgram.getProgramContext().setValue(tmode, a, a, java.math.BigInteger.valueOf(v & 1));
                    disassemble(a);
                }
                if (createFunction(a, null) != null) added++; else bad++;
            } catch (Exception e) { println("VitaAddSeeds: " + line + ": " + e.getMessage()); bad++; }
        }
        println("VitaAddSeeds: added " + added + ", already functions " + had + ", not code " + bad);
    }
}
