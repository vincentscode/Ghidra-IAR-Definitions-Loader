// Loads an IAR Embedded Workbench .ddf file.
// @author vincent
// @category DECT
// @menupath Tools.Load IAR DDF File

import java.io.BufferedReader;
import java.io.FileReader;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;

public class LoadIarDdfFile extends GhidraScript {

    private static final Pattern MEMORY_LINE = Pattern.compile(
            "^\\s*Memory\\d+\\s*=\\s*(\\S+)\\s+\\S+\\s+"
            + "(0x[0-9A-Fa-f]+)\\s+(0x[0-9A-Fa-f]+)\\s+(R|RW)\\s*$"
    );

    private static final Pattern START_LINE = Pattern.compile(
            "^\\s*Start\\s*=\\s*(Fixed|Indirect)\\s+(0x[0-9A-Fa-f]+).*$"
    );

    private static final Pattern INT_LINE = Pattern.compile(
            "^\\s*Interrupt\\d+\\s*=\\s*(\\S+)\\s+\\d+\\s+(0x[0-9A-Fa-f]+).*$"
    );

    private static boolean isVolatileName(String n) {
        return n.equals("SFR") || n.equals("DSP_SFR");
    }

    private static boolean isExecutableName(String n) {
        return n.equals("PROGRAM_FLASH") || n.equals("BOOT_ROM") || n.equals("DSP_ROM") || n.equals("RAM");
    }

    @Override
    protected void run() throws Exception {
        java.io.File file = askFile("Select IAR .ddf file", "Load");
        if (file == null) {
            return;
        }

        Memory mem = currentProgram.getMemory();
        SymbolTable st = currentProgram.getSymbolTable();
        String section = "";
        int memBlocks = 0, vectors = 0;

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

                if (section.equals("[memory]")) {
                    Matcher m = MEMORY_LINE.matcher(line);
                    if (!m.matches()) {
                        continue;
                    }

                    String name = m.group(1);
                    long start = Long.parseLong(m.group(2).substring(2), 16);
                    long end = Long.parseLong(m.group(3).substring(2), 16);
                    boolean write = m.group(4).equals("RW");
                    Address addr = toAddr(start);

                    if (mem.getBlock(addr) != null) {
                        println("Skipping existing block at " + addr + " (" + name + ")");
                        continue;
                    }
                    MemoryBlock blk = mem.createUninitializedBlock(name, addr, end - start + 1, false);
                    blk.setRead(true);
                    blk.setWrite(write);
                    blk.setExecute(isExecutableName(name));
                    blk.setVolatile(isVolatileName(name));
                    memBlocks++;
                    println(String.format("Created %s 0x%X-0x%X %s%s%s", name, start, end, write ? "RW" : "R ", blk.isExecute() ? "X" : " ", blk.isVolatile() ? " volatile" : ""));

                } else if (section.equals("[programstartaddress]")) {
                    Matcher m = START_LINE.matcher(line);
                    if (!m.matches()) {
                        continue;
                    }
                    String kind = m.group(1);
                    long val = Long.parseLong(m.group(2).substring(2), 16);
                    if (kind.equalsIgnoreCase("Fixed")) {
                        Address entry = toAddr(val);
                        addEntryPoint(entry);
                        createLabel(entry, "_reset", true, SourceType.IMPORTED);
                        println(String.format("Entry point set to 0x%X (_reset)", val));
                    } else {
                        println("Indirect start address at " + m.group(2) + " — set entry point manually after loading flash.");
                    }

                } else if (section.equals("[interruptlist]")) {
                    Matcher m = INT_LINE.matcher(line);
                    if (!m.matches()) {
                        continue;
                    }
                    String name = m.group(1);
                    long vec = Long.parseLong(m.group(2).substring(2), 16);
                    // CR16C vector table starts at BOOT_ROM (0xFEF000); each entry is 4 bytes.
                    long vecAddr = 0xFEF000L + (vec * 4);
                    Address addr = toAddr(vecAddr);
                    if (mem.getBlock(addr) == null) {
                        continue;
                    }
                    createLabel(addr, "VEC_" + name, true, SourceType.IMPORTED);
                    vectors++;
                }
            }
        }

        println(String.format("DDF import done: %d memory blocks, %d interrupt labels", memBlocks, vectors));
    }
}
