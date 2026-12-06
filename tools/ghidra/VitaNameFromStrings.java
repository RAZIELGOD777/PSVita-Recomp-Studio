// Names Ghidra's FUN_<addr> functions from the strings they use:
//  "Class::Method..." debug text (one distinct one)   -> Class::Method (a C++ class namespace)
//  "GFx_SomeLoader - ..." style message prefixes        -> GFx_SomeLoader
//  "c:/depot/.../File.cpp" assert paths                 -> File_<addr>
// Writes out/renames.tsv.
//@category Vita
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

public class VitaNameFromStrings extends GhidraScript {
    static final Pattern METHOD = Pattern.compile("^([A-Za-z_][A-Za-z0-9_]*)::(~?[A-Za-z_][A-Za-z0-9_]*)");
    static final Pattern PREFIX = Pattern.compile("^((?:GFx|hk|FMOD|Scaleform)[A-Za-z0-9_]*_?[A-Za-z0-9_]+)(?: -|:| \\(|$)");
    static final Pattern PATH = Pattern.compile("([A-Za-z0-9_]+)\\.(cpp|c|inl|h)$");

    @Override public void run() throws Exception {
        String outDir = getScriptArgs().length > 0 ? getScriptArgs()[0] : "out";
        Listing L = currentProgram.getListing();
        ReferenceManager rm = currentProgram.getReferenceManager();
        SymbolTable st = currentProgram.getSymbolTable();
        PrintWriter log = new PrintWriter(Files.newBufferedWriter(Paths.get(outDir, "renames.tsv")));
        int nm = 0, np = 0, nf = 0;
        Map<String, Integer> used = new HashMap<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (monitor.isCancelled()) break;
            if (!f.getName().startsWith("FUN_")) continue;
            Set<String> methods = new LinkedHashSet<>(), prefixes = new LinkedHashSet<>(), files = new LinkedHashSet<>();
            for (Address a : f.getBody().getAddresses(true)) {
                for (Reference r : rm.getReferencesFrom(a)) {
                    String s = stringAt(r.getToAddress());
                    if (s == null) {   // a literal pool word pointing to a string
                        Data d = L.getDataAt(r.getToAddress());
                        if (d != null && d.isPointer() && d.getValue() instanceof Address) s = stringAt((Address) d.getValue());
                    }
                    if (s == null) continue;
                    Matcher m = METHOD.matcher(s);
                    if (m.find()) { methods.add(m.group(1) + "::" + m.group(2)); continue; }
                    m = PREFIX.matcher(s);
                    if (m.find()) { prefixes.add(m.group(1)); continue; }
                    m = PATH.matcher(s.replace('\\', '/'));
                    if (m.find() && s.contains("/") || s.contains("\\")) { if (m.find(0)) files.add(m.group(1)); }
                }
            }
            String old = f.getName();
            try {
                if (methods.size() == 1) {
                    String[] p = methods.iterator().next().split("::");
                    Namespace ns = st.getNamespace(p[0], currentProgram.getGlobalNamespace());
                    if (ns == null) ns = st.createClass(currentProgram.getGlobalNamespace(), p[0], SourceType.ANALYSIS);
                    String n = unique(used, p[0] + "::" + p[1], p[1]);
                    f.setParentNamespace(ns); f.setName(n, SourceType.ANALYSIS); nm++;
                    log.println(f.getEntryPoint() + "\t" + old + "\t" + p[0] + "::" + n + "\tmethod string");
                } else if (prefixes.size() == 1) {
                    String n = unique(used, prefixes.iterator().next(), prefixes.iterator().next());
                    f.setName(n, SourceType.ANALYSIS); np++;
                    log.println(f.getEntryPoint() + "\t" + old + "\t" + n + "\tmessage prefix");
                } else if (files.size() == 1) {
                    String n = files.iterator().next() + "_" + f.getEntryPoint();
                    f.setName(n, SourceType.ANALYSIS); nf++;
                    log.println(f.getEntryPoint() + "\t" + old + "\t" + n + "\tsource file");
                }
            } catch (Exception e) { /* name clash etc: keep FUN_ */ }
        }
        log.close();
        println("VitaNameFromStrings: methods " + nm + ", prefixes " + np + ", files " + nf);
    }
    private String unique(Map<String, Integer> used, String key, String base) {
        int k = used.merge(key, 1, Integer::sum);
        return k == 1 ? base : base + "_" + k;
    }
    private String stringAt(Address a) {
        Data d = currentProgram.getListing().getDataAt(a);
        if (d == null || !d.hasStringValue()) return null;
        Object v = d.getValue();
        return v instanceof String ? (String) v : null;
    }
}
