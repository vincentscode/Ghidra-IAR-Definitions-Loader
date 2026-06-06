// Loads an IAR Embedded Workbench .sfr file.
// @author vincent
// @category DECT
// @menupath Tools.Load IAR SFR File

import java.io.BufferedReader;
import java.io.FileReader;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

public class LoadIarSfrFile extends GhidraScript {

    private static final Pattern SFR_LINE = Pattern.compile(
            "^\\s*sfr\\s*=\\s*\"([^\"]+)\"\\s*,\\s*\"[^\"]+\"\\s*,\\s*"
            + "(0x[0-9A-Fa-f]+)\\s*,\\s*([0-9]+)\\s*,.*?"
            + "(?:bitRange=([0-9]+)(?:-([0-9]+))?)?\\s*$"
    );

    private static final Pattern RESET_LINE = Pattern.compile(
            "^\\s*Reset\\d+\\s*=\\s*(0x[0-9A-Fa-f]+)\\s+([0-9]+)\\s+(0x[0-9A-Fa-f]+|\\d+)\\s*$"
    );

    private static final Pattern GROUP_LINE = Pattern.compile(
            "^\\s*group\\s*=\\s*\"([^\"]+)\"\\s*(.*)$"
    );

    private static final Pattern QUOTED = Pattern.compile(
            "\"([^\"]+)\""
    );

    @Override
    protected void run() throws Exception {
        java.io.File file = askFile("Select IAR .sfr file", "Load");
        if (file == null) {
            return;
        }

        Listing listing = currentProgram.getListing();
        SymbolTable st = currentProgram.getSymbolTable();
        Map<String, StringBuilder> bitfieldNotes = new HashMap<>();

        int registers = 0, bitfields = 0, resets = 0, grouped = 0, skipped = 0;
        String section = "";

        try (BufferedReader br = new BufferedReader(new FileReader(file))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith(";")) {
                    continue;
                }

                if (line.startsWith("[")) {
                    section = line.toLowerCase();
                    continue;
                }

                if (section.equals("[sfr]")) {
                    Matcher m = SFR_LINE.matcher(line);
                    if (!m.matches()) {
                        skipped++;
                        continue;
                    }

                    String name = m.group(1);
                    long addrVal = Long.parseLong(m.group(2).substring(2), 16);
                    int size = Integer.parseInt(m.group(3));
                    String bitLo = m.group(4);
                    String bitHi = m.group(5);
                    Address addr = toAddr(addrVal);

                    if (bitLo != null) {
                        int dot = name.indexOf('.');
                        String parent = (dot > 0) ? name.substring(0, dot) : name;
                        String field = (dot > 0) ? name.substring(dot + 1) : name;
                        String range = (bitHi != null) ? (bitLo + "-" + bitHi) : bitLo;
                        bitfieldNotes
                                .computeIfAbsent(parent, k -> new StringBuilder())
                                .append("  [").append(range).append("] ").append(field).append('\n');
                        bitfields++;
                        continue;
                    }

                    if (currentProgram.getMemory().getBlock(addr) == null) {
                        skipped++;
                        continue;
                    }
                    createLabel(addr, name, true, SourceType.IMPORTED);
                    DataType dt = switch (size) {
                        case 1 ->
                            ByteDataType.dataType;
                        case 2 ->
                            WordDataType.dataType;
                        case 4 ->
                            DWordDataType.dataType;
                        default ->
                            null;
                    };
                    if (dt != null) {
                        try {
                            listing.clearCodeUnits(addr, addr.add(size - 1), false);
                            listing.createData(addr, dt);
                        } catch (Exception ignore) {
                            /* already typed, overlap, etc. */ }
                    }
                    registers++;

                } else if (section.equals("[sfrreset]")) {
                    Matcher m = RESET_LINE.matcher(line);
                    if (!m.matches()) {
                        continue;
                    }
                    long addrVal = Long.parseLong(m.group(1).substring(2), 16);
                    int size = Integer.parseInt(m.group(2));
                    String valStr = m.group(3);
                    long val = valStr.startsWith("0x")
                            ? Long.parseLong(valStr.substring(2), 16)
                            : Long.parseLong(valStr);
                    Address addr = toAddr(addrVal);
                    if (currentProgram.getMemory().getBlock(addr) == null) {
                        continue;
                    }

                    String note = String.format("reset = 0x%0" + (size * 2) + "X", val);
                    String existing = listing.getComment(CommentType.EOL, addr);
                    if (existing == null || existing.isEmpty()) {
                        listing.setComment(addr, CommentType.EOL, note);
                    } else if (!existing.contains("reset = ")) {
                        listing.setComment(addr, CommentType.EOL, existing + "  " + note);
                    }
                    resets++;

                } else if (section.equals("[sfrgroupinfo]")) {
                    Matcher m = GROUP_LINE.matcher(line);
                    if (!m.matches()) {
                        continue;
                    }
                    String groupName = sanitizeNs(m.group(1));
                    Namespace ns = st.getNamespace(groupName, null);
                    if (ns == null) {
                        ns = st.createNameSpace(null, groupName, SourceType.IMPORTED);
                    }
                    Matcher rm = QUOTED.matcher(m.group(2));
                    while (rm.find()) {
                        String reg = rm.group(1);
                        SymbolIterator it = st.getSymbols(reg);
                        while (it.hasNext()) {
                            Symbol s = it.next();
                            if (!s.getParentNamespace().equals(ns)) {
                                s.setNamespace(ns);
                                if (currentProgram.getBookmarkManager()
                                        .getBookmark(s.getAddress(), "SFR Group", groupName) == null) {
                                    createBookmark(s.getAddress(), "SFR Group", groupName);
                                }
                            }
                            grouped++;
                        }
                    }
                }
            }
        }

        for (Map.Entry<String, StringBuilder> e : bitfieldNotes.entrySet()) {
            SymbolIterator it = st.getSymbols(e.getKey());
            if (!it.hasNext()) {
                continue;
            }
            Address addr = it.next().getAddress();
            String header = e.getKey() + " bitfields:\n";
            String body = header + e.getValue();
            String existing = listing.getComment(CommentType.PLATE, addr);
            listing.setComment(addr, CommentType.PLATE,
                    (existing == null || existing.isEmpty()) ? body : existing + "\n" + body);
        }

        println(String.format(
                "SFR import done: %d regs, %d bitfields, %d reset values, %d group assignments, %d skipped",
                registers, bitfields, resets, grouped, skipped));
    }

    private static String sanitizeNs(String s) {
        return s.replaceAll("[^A-Za-z0-9_]", "_");
    }
}
