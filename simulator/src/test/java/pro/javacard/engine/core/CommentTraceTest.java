// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.core;

import apdu4j.core.CommandAPDU;
import apdu4j.prefs.Preferences;
import com.licel.jcardsim.utils.AIDUtil;
import org.testng.annotations.Test;
import pro.javacard.engine.CommentTrace;
import pro.javacard.engine.JavaCardEngine;
import pro.javacard.engine.testapplets.MemoryApplet;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Collectors;

import static org.testng.Assert.*;

public class CommentTraceTest {
    private static final String AID_HEX = "D23300000077" + "4D454D2D3031" + "01";
    private static final Pattern TRACE = Pattern.compile("\\w+\\.java:\\d+ (//.*)$");
    private static final Pattern CALLED = Pattern.compile("^(\\d+ |\\w+\\.java:\\d+ (-> )?)?(new )?\\S+( \\d+)?$");

    // Install, SELECT, INS 43, then INS 42 query and GC in both report formats; returns the trace lines
    private static List<String> run(Preferences prefs) {
        List<String> lines = new ArrayList<>();
        var eng = new JavaCardEngine.Builder().preferences(prefs).trace(lines::add).build();
        var aid = AIDUtil.create(AID_HEX);
        eng.installApplet(aid, MemoryApplet.class);
        try (var bibo = eng.connect()) {
            assertEquals(bibo.transmit(AIDUtil.select(aid)).getSW(), 0x9000);
            assertEquals(bibo.transmit(new CommandAPDU(0x00, 0x43, 0x00, 0x00, 256)).getSW(), 0x9000);
            assertEquals(bibo.transmit(new CommandAPDU(0x00, 0x42, 0x00, 0x00, 256)).getSW(), 0x9000);
            assertEquals(bibo.transmit(new CommandAPDU(0x00, 0x42, 0x00, 0x01, 256)).getSW(), 0x9000);
            assertEquals(bibo.transmit(new CommandAPDU(0x00, 0x42, 0x01, 0x01, 256)).getSW(), 0x9000);
            assertEquals(bibo.transmit(new CommandAPDU(0x00, 0x42, 0x01, 0x00, 256)).getSW(), 0x9000);
        }
        return lines;
    }

    private static List<String> traced(List<String> log) {
        return log.stream().map(TRACE::matcher).filter(Matcher::find).map(m -> m.group(1)).toList();
    }

    private static List<List<String>> reports(List<String> log, String mode) {
        List<List<String>> reports = new ArrayList<>();
        for (String line : log) {
            if (line.equals(mode + ":")) {
                reports.add(new ArrayList<>());
            } else if (!reports.isEmpty() && CALLED.matcher(line).matches()) {
                reports.get(reports.size() - 1).add(line);
            }
        }
        return reports;
    }

    @Test
    public void callsPerApdu() {
        assertEquals(run(Preferences.of()), List.of());

        var sized = reports(run(Preferences.of(JavaCardEngine.CALLS, CallLog.Mode.COUNT)), "counts");
        var counted = sized.stream().map(r -> r.stream().map(l -> l.substring(0, l.lastIndexOf(')') + 1)).toList()).toList();
        assertEquals(counted.size(), 7);
        assertTrue(counted.get(0).contains("1 MemoryApplet.install(byte[],short,byte)"), counted.get(0).toString());
        for (List<String> r : counted.subList(1, counted.size())) {
            List<Integer> counts = r.stream().map(l -> Integer.valueOf(l.substring(0, l.indexOf(' ')))).toList();
            assertEquals(counts, counts.stream().sorted(Comparator.reverseOrder()).toList(), r.toString());
            assertTrue(r.contains("1 MemoryApplet#process(APDU)"), r.toString());
            assertTrue(r.contains("1 Applet#selectingApplet()"), r.toString());
        }
        assertTrue(counted.stream().anyMatch(r -> !r.get(0).startsWith("1 ")), counted.toString());

        var lines = counted.stream().flatMap(List::stream).toList();
        assertTrue(lines.contains("1 MemoryApplet$Extended#extract(byte[],short)"), lines.toString());
        assertTrue(lines.contains("1 LegacyReport#extract(byte[],short)"), lines.toString());
        assertFalse(lines.stream().anyMatch(l -> l.contains("Object#")), lines.toString());
        for (String l : sized.stream().flatMap(List::stream).toList()) {
            assertEquals(l.endsWith(")"), !l.contains("MemoryApplet") && !l.contains("LegacyReport"), l);
        }
        // an applet method ends with the instructions it executed: SELECT returns early, doGlobals runs all its 28
        assertTrue(sized.get(1).contains("1 MemoryApplet#process(APDU) 4"), sized.toString());
        assertTrue(sized.get(2).contains("1 MemoryApplet#doGlobals(APDU,byte[]) 28"), sized.toString());

        // trace puts the source line in front of every call and adds the call sites within the applet
        var sited = reports(run(Preferences.of(JavaCardEngine.CALLS, CallLog.Mode.TRACE)), "calls");
        for (String l : sited.stream().flatMap(List::stream).toList()) {
            assertTrue(l.matches("\\w+\\.java:\\d+ .*"), l);
        }
        // the instructions each invocation executed add up to the count totals
        Function<List<String>, Map<String, Integer>> executed = r -> r.stream().filter(l -> !l.endsWith(")"))
                .collect(Collectors.toMap(l -> l.substring(l.indexOf(' ') + 1, l.lastIndexOf(' ')), l -> Integer.valueOf(l.substring(l.lastIndexOf(' ') + 1)), Integer::sum));
        assertEquals(sited.stream().map(executed).toList(), sized.stream().map(executed).toList());
        sited = sited.stream().map(r -> r.stream().map(l -> l.replaceFirst("\\) \\d+$", ")")).toList()).toList();
        List<String> query = sited.get(3);
        List<String> flow = List.of(
                "MemoryApplet.java:74 MemoryApplet#process(APDU)",
                "MemoryApplet.java:93 -> MemoryApplet#report(byte)",
                "MemoryApplet.java:108 MemoryApplet#report(byte)",
                "MemoryApplet.java:96 -> MemoryApplet$Report#extract(byte[],short)",
                "MemoryApplet.java:33 MemoryApplet$Extended#extract(byte[],short)",
                "MemoryApplet.java:96 APDU#setOutgoingAndSend(short,short)");
        List<Integer> at = flow.stream().map(query::indexOf).toList();
        assertFalse(at.contains(-1), query.toString());
        assertEquals(at, at.stream().sorted().toList(), query.toString());

        var traced = sited.stream().map(r -> r.stream().filter(l -> !l.contains(" -> ")).map(l -> l.substring(l.indexOf(' ') + 1)).toList()).toList();
        assertEquals(traced.size(), counted.size());
        for (List<String> r : traced.subList(1, traced.size())) {
            assertTrue(r.indexOf("MemoryApplet#process(APDU)") < r.indexOf("Applet#selectingApplet()"), r.toString());
        }
        var tracetotals = traced.stream().map(r -> r.stream().collect(Collectors.groupingBy(Function.identity(), Collectors.counting()))).toList();
        var counttotals = counted.stream().map(r -> r.stream().collect(Collectors.toMap(l -> l.substring(l.indexOf(' ') + 1), l -> Long.valueOf(l.substring(0, l.indexOf(' ')))))).toList();
        assertEquals(tracetotals, counttotals);

        // stream drops the per-scope report and puts calls and comments on one logger in execution order
        var streamed = run(Preferences.of(JavaCardEngine.CALLS, CallLog.Mode.STREAM, JavaCardEngine.TRACE_FILTER, "."));
        var dispatch = streamed.stream().filter(l -> l.endsWith("// step: Dispatch on INS")).findFirst().orElseThrow();
        assertTrue(streamed.indexOf("MemoryApplet.java:74 MemoryApplet#process(APDU)") < streamed.indexOf(dispatch), streamed.toString());
        assertTrue(streamed.indexOf(dispatch) < streamed.indexOf("MemoryApplet.java:83 APDU#getBuffer()"), streamed.toString());
    }

    @Test
    public void commentLinesFollowExecution() throws IOException {
        // Silent without a filter
        List<String> log = run(Preferences.of());
        assertEquals(traced(log), List.of());

        // "." logs every comment inside a method body, whatever its text: once above a loop, per iteration inside,
        // at the end of a void method on return; a comment above a class, field or method never fires
        log = run(Preferences.of(JavaCardEngine.TRACE_FILTER, "."));
        assertEquals(traced(log), List.of(
                "// step: Dispatch on INS",
                "// step: Dispatch on INS",
                "// step: P2 picks the report format",
                "// Two shorts per reading",
                "// Two shorts per reading",
                "// Two shorts per reading",
                "// step: Done",
                "// step: Dispatch on INS",
                "// step: P2 picks the report format",
                "// step: Three readings",
                "// step: One reading",
                "// step: One reading",
                "// step: One reading",
                "// step: Done",
                "// step: Dispatch on INS",
                "// step: P2 picks the report format",
                "// step: A refused request surfaces as SystemException",
                "// step: Done",
                "// step: Dispatch on INS",
                "// step: P2 picks the report format",
                "// step: Refuse when the runtime cannot delete objects",
                "// step: Done"));

        // The filter regex is searched in the comment line; only matching lines are injected
        assertEquals(traced(run(Preferences.of(JavaCardEngine.TRACE_FILTER, "request"))), List.of(
                "// step: A refused request surfaces as SystemException"));

        // A malformed regex fails at engine construction
        assertThrows(PatternSyntaxException.class, () -> run(Preferences.of(JavaCardEngine.TRACE_FILTER, "(")));

        // Instrumenting the already instrumented test classes again changes nothing; the comment javac compiled away is reported
        Path classes = Path.of("target/test-classes");
        Path out = Files.createTempDirectory("traced");
        List<String> warnings = new ArrayList<>();
        try {
            CommentTrace.instrument(classes, List.of(Path.of("src/test/java")), out, StandardCharsets.UTF_8, warnings::add);
            for (String name : List.of("MemoryApplet", "LegacyReport")) {
                Path applet = Path.of("pro/javacard/engine/testapplets/" + name + ".class");
                assertEquals(Files.readAllBytes(out.resolve(applet)), Files.readAllBytes(classes.resolve(applet)));
            }
            // A processed class without body comments carries an empty attribute
            Path report = Path.of("pro/javacard/engine/testapplets/MemoryApplet$Report.class");
            assertEquals(Files.readAllBytes(out.resolve(report)), Files.readAllBytes(classes.resolve(report)));
            assertTrue(new String(Files.readAllBytes(classes.resolve(report)), StandardCharsets.ISO_8859_1).contains("CommentTrace"));
        } finally {
            try (var files = Files.walk(out)) {
                files.sorted(Comparator.reverseOrder()).map(Path::toFile).forEach(File::delete);
            }
        }
        String dropped = "// step: Never compiled: no code follows it in its block, dropped";
        assertTrue(warnings.stream().anyMatch(w -> w.startsWith(Path.of("src/test/java/pro/javacard/engine/testapplets/MemoryApplet.java") + ":") && w.endsWith(dropped)), warnings.toString());
    }
}
