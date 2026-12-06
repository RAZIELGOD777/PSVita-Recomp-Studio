// Exports raw p-code for every function, for the PSVita Recomp Studio recompiler.
//   <out>/pcode.bin  (big-endian)     <out>/registers.tsv  (name, offset, size)
// pcode.bin: "VPC1", u32 nUserops, {utf name}*, u32 nFuncs,
//   per function: u32 entry, utf name, u32 nInstr,
//     per instruction: u32 addr, u8 len, u8 thumb, u16 nFlows, u32 flow*, u16 nOps,
//       per op: u16 opcode, u8 hasOut, u8 nIn, [out varnode], in varnode*
//         varnode: u8 space (0 const 1 register 2 ram 3 unique), u8 size, u64 offset
//@category Vita
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class VitaExportPcode extends GhidraScript {
    @Override public void run() throws Exception {
        String outDir = getScriptArgs().length > 0 ? getScriptArgs()[0] : ".";
        Files.createDirectories(Paths.get(outDir));
        Language lang = currentProgram.getLanguage();
        try (PrintWriter rw = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, "registers.tsv")))) {
            for (Register r : lang.getRegisters())
                if (r.getAddressSpace().isRegisterSpace()) rw.println(r.getName() + "\t" + r.getOffset() + "\t" + r.getMinimumByteSize());
        }
        Register tmode = currentProgram.getProgramContext().getRegister("TMode");
        DataOutputStream o = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(Paths.get(outDir, "pcode.bin")), 1 << 20));
        o.writeBytes("VPC1");
        int nu = lang.getNumberOfUserDefinedOpNames();
        o.writeInt(nu);
        for (int i = 0; i < nu; i++) o.writeUTF(lang.getUserDefinedOpName(i));
        FunctionManager fm = currentProgram.getFunctionManager();
        // the functions in the program itself (getFunctionCount also counts external ones)
        List<Function> funcs = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) if (!f.isExternal()) funcs.add(f);
        o.writeInt(funcs.size());
        Listing L = currentProgram.getListing();
        int nf = 0; long ni = 0;
        for (Function f : funcs) {
            if (monitor.isCancelled()) break;
            o.writeInt((int) f.getEntryPoint().getOffset());
            o.writeUTF(f.getName(true));
            List<Instruction> ins = new ArrayList<>();
            for (Instruction i : L.getInstructions(f.getBody(), true)) ins.add(i);
            o.writeInt(ins.size());
            for (Instruction i : ins) {
                o.writeInt((int) i.getAddress().getOffset());
                o.writeByte(i.getLength());
                int th = 0;
                if (tmode != null) { var v = currentProgram.getProgramContext().getValue(tmode, i.getAddress(), false); th = v != null && v.intValue() != 0 ? 1 : 0; }
                o.writeByte(th);
                Address[] fl = i.getFlows();
                o.writeShort(fl.length);
                for (Address a : fl) o.writeInt((int) a.getOffset());
                PcodeOp[] ops = i.getPcode();
                o.writeShort(ops.length);
                for (PcodeOp p : ops) {
                    o.writeShort(p.getOpcode());
                    Varnode out = p.getOutput();
                    o.writeByte(out != null ? 1 : 0);
                    o.writeByte(p.getNumInputs());
                    if (out != null) vn(o, out);
                    for (int k = 0; k < p.getNumInputs(); k++) vn(o, p.getInput(k));
                }
                ni++;
            }
            if (++nf % 5000 == 0) println("VitaExportPcode: " + nf + " functions");
        }
        o.close();
        println("VitaExportPcode: " + nf + " functions, " + ni + " instructions");
    }
    private void vn(DataOutputStream o, Varnode v) throws IOException {
        AddressSpace s = v.getAddress().getAddressSpace();
        int sp = v.isConstant() ? 0 : s.isRegisterSpace() ? 1 : v.isUnique() ? 3 : 2;
        o.writeByte(sp); o.writeByte(v.getSize()); o.writeLong(v.getOffset());
    }
}
