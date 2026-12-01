// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.globalplatform;

import apdu4j.core.BIBO;
import apdu4j.core.CommandAPDU;
import com.licel.jcardsim.utils.AIDUtil;
import javacard.framework.AID;
import javacard.framework.Applet;
import org.bouncycastle.util.encoders.Hex;
import org.testng.annotations.Test;
import pro.javacard.engine.JavaCardEngine;
import pro.javacard.engine.testapplets.CRELTestApplet;
import pro.javacard.engine.testapplets.CRSTestApplet;
import pro.javacard.engine.testapplets.GlobalPlatformTestApplet;
import pro.javacard.engine.testapplets.Libraries;
import pro.javacard.gp.GPException;
import pro.javacard.gp.GPRegistryEntry.Privilege;
import pro.javacard.gp.GPSession;
import pro.javacard.tlv.LV;
import pro.javacard.tlv.TLV;
import pro.javacard.tlv.Tag;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.testng.Assert.*;
import static pro.javacard.engine.globalplatform.GPTestUtils.gpAID;
import static pro.javacard.engine.globalplatform.GPTestUtils.openIsd;

// CRS surface + CREL notification pipeline (GPC v2.3.1 Amd C 3.8, 3.10, 3.11, 7.x, 8.x). CRS driven
// over raw CommandAPDUs (v1 has no SCP wrap); ISD lifecycle goes through GPSession.
public class ContactlessRegistryTest {

    // GPC v2.3.1 Amd C 3.11.1: well-known CRS AID.
    private static final AID CRS_AID = AIDUtil.create("A00000015143525300");

    // Host (X) and CREL target (T) AIDs used across scenarios.
    private static final AID PKG = AIDUtil.create("01020304050607080F");
    private static final AID X = GPTestUtils.test_aid("BBBB");
    private static final AID X2 = GPTestUtils.test_aid("CCCC");
    private static final AID T = GPTestUtils.test_aid("0101");

    // CRS APDU surface (engine-side mirror of EngineCRSApplet's private constants).
    private static final byte CRS_CLA = (byte) 0x80;
    private static final byte INS_GET_STATUS = (byte) 0xF2;
    private static final byte INS_SET_STATUS = (byte) 0xF0;
    private static final byte INS_GET_DATA = (byte) 0xCA;
    private static final byte P1_SET_AVAILABILITY = (byte) 0x01;
    private static final byte P1_GET_APPLICATIONS = (byte) 0x40;
    private static final byte P1_GET_DATA = (byte) 0x00;
    private static final byte P2_GET_DATA = (byte) 0xA5;

    // CL event constants (CLAppletEvent).
    private static final short EVENT_ACTIVATED = 0x0002;
    private static final short EVENT_DEACTIVATED = (short) 0x0082;
    private static final short EVENT_SELECTABLE = 0x0012;
    private static final short EVENT_DELETED = 0x0014;
    private static final short EVENT_CREL_ADDED = 0x000E;
    private static final short EVENT_DISPLAY_REQUIREMENT = 0x0015;

    // CL state byte values (GPCLRegistryEntry).
    private static final byte STATE_CL_DEACTIVATED = 0x00;
    private static final byte STATE_CL_ACTIVATED = 0x01;
    private static final byte STATE_CL_NON_ACTIVATABLE = (byte) 0x80;

    // Application life cycle bytes for SET STATUS [for application] (GPC v2.3.1 11.1.1; b8 = LOCK).
    private static final byte APP_SELECTABLE = 0x07;
    private static final byte APP_LOCKED = (byte) 0x87;

    // CRELTestApplet APDU surface.
    private static final byte CREL_CLA = (byte) 0x80;
    private static final byte CREL_INS_DUMP = (byte) 0xEE;
    private static final byte CREL_P1_READ = (byte) 0x00;
    private static final byte CREL_P1_SELF_SETCLSTATE = (byte) 0x03;
    private static final byte CREL_P1_CROSS_SETCLSTATE = (byte) 0x04;
    private static final byte CREL_P1_READ_SELF = (byte) 0x05;
    private static final byte INS_SET_CONFIG = (byte) 0x42;

    // CRS happy path: SELECT, GET DATA, INSTALL fan-out, GET STATUS, SET STATUS, DELETE
    // (with GPC v2.3.1 Amd C 3.10.4 self-dispatch suppression), reinstall.
    @Test
    public void crsLifecycleAndEvents() throws Exception {
        var sim = freshEngine();

        // 1. Fresh CRS at well-known AID. FCI Table 3-30: 6F { 84 <AID>, A5 { 9F08 0100, 80 <ctr> } }, ctr=0.
        byte[] initialCounter;
        try (var bibo = sim.connect()) {
            initialCounter = parseUpdateCounter(selectAID(bibo, CRS_AID));
            assertEquals(initialCounter, new byte[]{0x00, 0x00});
        }

        // 2. GET DATA P1=00 P2=A5 returns the A5 template byte-identical to the SELECT FCI;
        // repeated SELECTs do not advance the counter (GPC v2.3.1 Amd C 3.11.6).
        try (var bibo = sim.connect()) {
            byte[] fromSelect = TLV.parse(selectAID(bibo, CRS_AID)).find(0x6F, 0xA5)
                    .orElseThrow(() -> new AssertionError("FCI must carry tag A5")).encode();
            var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_DATA, P1_GET_DATA, P2_GET_DATA, 256));
            assertEquals(resp.getSW(), 0x9000);
            assertEquals(resp.getData(), fromSelect);
        }
        try (var bibo = sim.connect()) {
            byte[] second = parseUpdateCounter(selectAID(bibo, CRS_AID));
            assertEquals(second, initialCounter);
        }

        // 3. INSTALL X with CREL add-list at T and initial activation 0x01. CREL observes
        // EVENT_CREL_ADDED, EVENT_SELECTABLE, EVENT_ACTIVATED (GPC v2.3.1 Amd C 3.8.3 + 3.10.2).
        try (var bibo = sim.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            installXWithParams(gp, buildEf(true, T));
        }
        try (var bibo = sim.connect()) {
            var events = dumpCrelEvents(bibo);
            assertEquals(events.size(), 3);
            assertEvent(events.get(0), EVENT_CREL_ADDED, X);
            assertEvent(events.get(1), EVENT_SELECTABLE, X);
            assertEvent(events.get(2), EVENT_ACTIVATED, X);
        }

        // 4. Global counter advanced by 4: INSTALL T and INSTALL X bump it directly; X's CREL add and X's
        // initial CL activation each bump X's own counter, which cascades to the global one (GPC v2.3 Amd C
        // 3.11.2.3). X's per-Application counter is therefore 2 - distinct from the global 4.
        try (var bibo = sim.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_ACTIVATED);
            assertEquals(findUpdateCounterInGetStatus(bibo, X), 2);
        }
        try (var bibo = sim.connect()) {
            selectAID(bibo, CRS_AID);
            var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_DATA, P1_GET_DATA, P2_GET_DATA, 256));
            assertEquals(resp.getSW(), 0x9000);
            byte[] ctr = TLV.parse(resp.getData()).get(0).find(0x80)
                    .orElseThrow(() -> new AssertionError("80 missing from GET DATA body")).value();
            assertEquals(((ctr[0] & 0xFF) << 8) | (ctr[1] & 0xFF), 4);
        }

        // 5. SET STATUS P1=01 P2=00 flips X to DEACTIVATED; CREL observes EVENT_DEACTIVATED,
        // state persists (GPC v2.3.1 Amd C 3.11.4.2.1 + 3.10.2).
        try (var bibo = sim.connect()) {
            selectAID(bibo, CRS_AID);
            byte[] data = TLV.of(0x4F, AIDUtil.bytes(X)).encode();
            var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_DEACTIVATED, data));
            assertEquals(resp.getSW(), 0x9000);
        }
        try (var bibo = sim.connect()) {
            var events = dumpCrelEvents(bibo);
            assertEquals(events.size(), 4);
            assertEvent(events.get(3), EVENT_DEACTIVATED, X);
        }
        try (var bibo = sim.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_DEACTIVATED);
            // deactivation is another CRS event on X: per-Application counter 2 -> 3.
            assertEquals(findUpdateCounterInGetStatus(bibo, X), 3);
        }
        try (var bibo = sim.connect("T=CL")) {
            selectAID(bibo, SecurityDomainApplet.OPEN_AID);
            // GPC v2.3.1 Amd C 6.3.1: DEACTIVATED is no candidate over the contactless interface, so the
            // SELECT misses and lands on the ISD, which answers with application not found.
            assertEquals(bibo.transmit(AIDUtil.select(X)).getSW(), 0x6A82);
        }
        try (var bibo = sim.connect()) {
            // the same Application stays selectable over the contact interface
            assertEquals(bibo.transmit(AIDUtil.select(X)).getSW(), 0x9000);
        }

        // 6. DELETE fires EVENT_DELETED to the host's CREL list but NOT to the host itself
        // (GPC v2.3.1 Amd C 3.10.2 + 3.10.4 self-dispatch suppression). Snapshot X's self log first.
        try (var bibo = sim.connect()) {
            selectAID(bibo, X);
            var dump = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_READ_SELF, 0x00, 256));
            assertEquals(dump.getSW(), 0x9000);
            // Self log records: event(2) | prev-null(1); prev-null must be 0x01 for every record.
            byte[] data = dump.getData();
            for (int i = 0; i < data.length; i += 3) {
                short ev = (short) (((data[i] & 0xFF) << 8) | (data[i + 1] & 0xFF));
                assertNotEquals(ev, EVENT_DELETED);
                assertEquals(data[i + 2], (byte) 0x01);
            }
        }
        try (var bibo = sim.connect()) {
            openIsd(bibo).deleteAID(gpAID(X), false);
        }
        try (var bibo = sim.connect()) {
            var events = dumpCrelEvents(bibo);
            assertEvent(events.get(events.size() - 1), EVENT_DELETED, X);
        }

        // 7. Re-install X (T re-listed) and confirm T resumes receiving events (GPC v2.3.1 Amd C 3.8.2).
        try (var bibo = sim.connect()) {
            installXWithParams(openIsd(bibo), buildEf(false, T));
        }
        int eventsBeforeActivate;
        try (var bibo = sim.connect()) {
            eventsBeforeActivate = dumpCrelEvents(bibo).size();
        }
        try (var bibo = sim.connect()) {
            selectAID(bibo, CRS_AID);
            byte[] data = TLV.of(0x4F, AIDUtil.bytes(X)).encode();
            var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_ACTIVATED, data));
            assertEquals(resp.getSW(), 0x9000);
        }
        try (var bibo = sim.connect()) {
            var events = dumpCrelEvents(bibo);
            assertEquals(events.size(), eventsBeforeActivate + 1);
            assertEvent(events.get(events.size() - 1), EVENT_ACTIVATED, X);
        }
    }

    // CRS APDU contract: well-formed paths (paging, match-all, multi-AID, mixed warning) and
    // malformed/parameter-bound rejections (GPC v2.3.1 Amd C 3.11).
    @Test
    public void crsApduContract() throws Exception {
        // 1. Paging: 20 CL applets push GET STATUS past 256 bytes. First chunk 6310, P2 bit 0=1
        // continuations, 9000 terminates; stale continuation after 9000 -> 6985 (Table 3-16).
        var sim = new JavaCardEngine.Builder().build();
        Libraries.load(sim);
        int n = 20;
        var aids = new ArrayList<AID>();
        var modules = new LinkedHashMap<AID, Class<? extends Applet>>();
        for (int i = 0; i < n; i++) {
            byte[] raw = new byte[]{(byte) 0xD2, 0x45, 0x00, 0x00, 0x00, 0x77, 0x10, 0x00, (byte) i};
            var aid = AIDUtil.create(raw);
            aids.add(aid);
            modules.put(aid, GlobalPlatformTestApplet.class);
        }
        GPTestUtils.load(sim, PKG, modules);
        try (var bibo = sim.connect()) {
            var gp = openIsd(bibo);
            for (var aid : aids) {
                gp.installAndMakeSelectable(gpAID(PKG), gpAID(aid), gpAID(aid),
                        EnumSet.noneOf(Privilege.class), new byte[0]);
            }
        }
        try (var bibo = sim.connect()) {
            selectAID(bibo, CRS_AID);
            byte[] filter = TLV.of(0x4F, new byte[0]).encode();
            var first = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x00, filter, 256));
            assertEquals(first.getSW(), 0x6310);
            assertTrue(first.getData().length > 0);

            // Restart mid-paging: a fresh initial call (P2 bit 0 = 0) must succeed.
            var restart = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x00, filter, 256));
            assertTrue(restart.getSW() == 0x6310 || restart.getSW() == 0x9000);

            // Drain the restarted sequence; every installed AID present in the reassembled body.
            var assembled = new ByteArrayOutputStream();
            assembled.writeBytes(restart.getData());
            var resp = restart;
            int chunks = 1;
            while (resp.getSW() == 0x6310) {
                resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x01, filter, 256));
                assembled.writeBytes(resp.getData());
                chunks++;
            }
            assertEquals(resp.getSW(), 0x9000);
            assertTrue(chunks >= 2);
            var entries = TLV.parse(assembled.toByteArray());
            var seen = new ArrayList<AID>();
            for (var entry : entries) {
                assertEquals(entry.tag(), Tag.ber(0x61));
                var aidTlv = entry.find(0x4F).orElse(null);
                if (aidTlv != null) {
                    seen.add(AIDUtil.create(aidTlv.value()));
                }
            }
            for (var aid : aids) {
                assertTrue(seen.contains(aid));
            }

            // Stale continuation after 9000 -> 6985 (GPC v2.3.1 Amd C 3.11.3.2.2).
            var stale = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x01, filter, 256));
            assertEquals(stale.getSW(), 0x6985);
        }

        // 2. Multi-AID SET STATUS processes each 4F in command order (GPC v2.3.1 Amd C Table 3-23).
        // X and X2 (sharing CREL T) flipped ACTIVATED in one shot; both EVENT_ACTIVATED in order.
        var simMulti = new JavaCardEngine.Builder().build();
        Libraries.load(simMulti);
        GPTestUtils.load(simMulti, PKG, Map.of(T, CRELTestApplet.class, X, CRELTestApplet.class, X2, GlobalPlatformTestApplet.class));
        try (var bibo = simMulti.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            installXWithParams(gp, buildEf(false, T));
            installAtAidWithParams(gp, X2, buildEf(false, T));
        }
        try (var bibo = simMulti.connect()) {
            selectAID(bibo, CRS_AID);
            byte[] data = TLV.encode(
                    TLV.of(0x4F, AIDUtil.bytes(X)),
                    TLV.of(0x4F, AIDUtil.bytes(X2)));
            var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_ACTIVATED, data));
            assertEquals(resp.getSW(), 0x9000);
        }
        try (var bibo = simMulti.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_ACTIVATED);
            assertEquals(findClStateInGetStatus(bibo, X2), STATE_CL_ACTIVATED);
        }
        try (var bibo = simMulti.connect()) {
            var events = dumpCrelEvents(bibo);
            assertEquals(events.size(), 6);
            var tail = events.subList(events.size() - 2, events.size());
            assertEvent(tail.get(0), EVENT_ACTIVATED, X);
            assertEvent(tail.get(1), EVENT_ACTIVATED, X2);
        }

        // 3. Mixed SET STATUS: valid X activates while an unknown AID and a self-NON_ACTIVATABLE applet
        // both land in the A1 failed list (GPC v2.3.1 Amd C 3.11.4.2 / 3.11.4.3.1), SW=6320; processing
        // continues past each failure.
        var simMixed = freshEngine();
        try (var bibo = simMixed.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            installXWithParams(gp, buildEf(false, T));
        }
        // T transitions itself to NON_ACTIVATABLE (GPC v2.3.1 Amd C 8.1); only the applet itself may.
        try (var bibo = simMixed.connect()) {
            selectAID(bibo, T);
            var na = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_SELF_SETCLSTATE, STATE_CL_NON_ACTIVATABLE));
            assertEquals(na.getData()[0], STATE_CL_NON_ACTIVATABLE);
        }
        byte[] unknown = Hex.decode("DEADBEEF00");
        try (var bibo = simMixed.connect()) {
            selectAID(bibo, CRS_AID);
            byte[] data = TLV.encode(
                    TLV.of(0x4F, AIDUtil.bytes(X)),
                    TLV.of(0x4F, unknown),
                    TLV.of(0x4F, AIDUtil.bytes(T)));
            var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_ACTIVATED, data));
            assertEquals(resp.getSW(), 0x6320);
            var a1 = TLV.parse(resp.getData()).get(0);
            assertEquals(a1.tag(), Tag.ber(0xA1));
            // Both the unknown AID and the NON_ACTIVATABLE T are listed, in command order; X is not.
            var failed = TLV.parse(a1.value());
            assertEquals(failed.size(), 2);
            assertEquals(failed.get(0).value(), unknown);
            assertEquals(failed.get(1).value(), AIDUtil.bytes(T));
        }
        try (var bibo = simMixed.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_ACTIVATED);        // valid AID processed
            assertEquals(findClStateInGetStatus(bibo, T), STATE_CL_NON_ACTIVATABLE);  // refusal left T untouched
        }

        // 4. Malformed / parameter-bound rejections.
        var simNeg = new JavaCardEngine.Builder().build();
        try (var bibo = simNeg.connect()) {
            selectAID(bibo, CRS_AID);

            // GET STATUS absent data field -> 6A80 (GPC v2.3.1 Amd C 3.11.3.2.3).
            var absent = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x00, 256));
            assertEquals(absent.getSW(), 0x6A80);

            // GET STATUS without any 4F tag in the data field -> 6A80.
            byte[] no4f = TLV.of(0x5C, new byte[]{0x4F}).encode();
            var missing = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x00, no4f, 256));
            assertEquals(missing.getSW(), 0x6A80);

            // Empty 4F is the "match all" sentinel; returns CL entries, each in a 61 template.
            byte[] match = TLV.of(0x4F, new byte[0]).encode();
            byte[] body = getStatusAll(bibo);
            assertTrue(body.length > 0);
            for (var e : TLV.parse(body)) {
                assertEquals(e.tag(), Tag.ber(0x61));
            }

            // RFU bit in P2 (only bit 0 defined, Table 3-13) -> 6A86.
            var rfu = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x02, match, 256));
            assertEquals(rfu.getSW(), 0x6A86);

            // Continuation with no prior 6310 -> 6985 (GPC v2.3.1 Amd C 3.11.3.2.2).
            var cont = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x01, match, 256));
            assertEquals(cont.getSW(), 0x6985);

            // GET DATA wrong P1/P2 -> 6A86 (only P1=00 P2=A5 defined, GPC v2.3.1 Amd C Table 3-31).
            var badP1 = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_DATA, 0x01, P2_GET_DATA, 256));
            assertEquals(badP1.getSW(), 0x6A86);
            var badP2 = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_DATA, P1_GET_DATA, 0x00, 256));
            assertEquals(badP2.getSW(), 0x6A86);
            var badBoth = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_DATA, 0x02, 0xC0, 256));
            assertEquals(badBoth.getSW(), 0x6A86);

            // SET STATUS unknown AID -> 6320 + A1 list with the failed AID (GPC v2.3.1 Amd C 3.11.4.3.1).
            byte[] unkAid = Hex.decode("A1A2A3A4A5");
            byte[] unkData = TLV.of(0x4F, unkAid).encode();
            var unk = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_ACTIVATED, unkData));
            assertEquals(unk.getSW(), 0x6320);
            var unkParsed = TLV.parse(unk.getData());
            assertEquals(unkParsed.size(), 1);
            assertEquals(unkParsed.get(0).tag(), Tag.ber(0xA1));
            var unkInner = TLV.parse(unkParsed.get(0).value());
            assertEquals(unkInner.size(), 1);
            assertEquals(unkInner.get(0).tag(), Tag.ber(0x4F));
            assertEquals(unkInner.get(0).value(), unkAid);

            // Malformed TLV: "4F 05 A1" declares 5 bytes but supplies 1 -> 6A80.
            var malformed = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_ACTIVATED, Hex.decode("4F05A1")));
            assertEquals(malformed.getSW(), 0x6A80);

            // CRS data field is a sequence of top-level 4F primitives; a 61-wrapped 4F must NOT
            // be accepted as top-level (GPC v2.3.1 Amd C Tables 3-14 / 3-23) -> both 6A80.
            byte[] wrappedAid = TLV.build(0x61).add(0x4F, AIDUtil.bytes(X)).encode();
            var wrappedSet = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_ACTIVATED, wrappedAid));
            assertEquals(wrappedSet.getSW(), 0x6A80);
            byte[] wrappedFilter = TLV.build(0x61).add(0x4F, new byte[0]).encode();
            var wrappedGet = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x00, wrappedFilter, 256));
            assertEquals(wrappedGet.getSW(), 0x6A80);

            // SET STATUS P2=NON_ACTIVATABLE rejected: only the applet itself may enter it
            // (GPC v2.3.1 Amd C 3.11.4.2.2) -> 6A86.
            byte[] xData = TLV.of(0x4F, AIDUtil.bytes(X)).encode();
            var na = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_NON_ACTIVATABLE, xData));
            assertEquals(na.getSW(), 0x6A86);

            // P1=04 (OPEN scope) is unsupported; only the Applications scope (P1=40) is implemented -> 6A86.
            var openScope = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, 0x04, 0x00, match, 256));
            assertEquals(openScope.getSW(), 0x6A86);

            // Wrong CLA (anything outside {0x80, 0x84}) -> 6E00.
            var wrongCla = bibo.transmit(new CommandAPDU(0x00, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x00));
            assertEquals(wrongCla.getSW(), 0x6E00);
        }

        // 5. Filterable query (GPC v2.3.1 Amd C 3.11.3 + Table 3-9). X is installed with 87 (family) +
        // 88 (display required = 01) and ACTIVATED; T carries no Application Information.
        byte family = 0x20;
        var simFilter = freshEngine();
        try (var bibo = simFilter.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            installXWithParams(gp, TLV.build(0xEF)
                    .add(TLV.build(0xA0).add(0x81, new byte[]{STATE_CL_ACTIVATED}))
                    .add(TLV.build(0xA1).add(0x87, new byte[]{family}).add(0x88, new byte[]{0x01})));
        }
        try (var bibo = simFilter.connect()) {
            selectAID(bibo, CRS_AID);

            // No 5C -> all available data (4F, 9F70, 87, 88) for X.
            var x = find61(getStatus(bibo, X), X);
            assertTrue(x.find(0x4F).isPresent() && x.find(0x9F70).isPresent());
            assertEquals(val(x, 0x87), new byte[]{family});
            assertEquals(val(x, 0x88), new byte[]{0x01});

            // Absent 88 still materializes the 3.6 default; T (no Application Information) reads 88 01 00.
            assertEquals(val(find61(getStatus(bibo, T), T), 0x88), new byte[]{0x00});

            // 5C = {88, 9F70}: those plus the always-present 4F+9F70; 87 excluded.
            x = find61(getStatus(bibo, X, tagList(0x88, 0x9F70)), X);
            assertTrue(x.find(0x4F).isPresent() && x.find(0x9F70).isPresent());
            assertEquals(val(x, 0x88), new byte[]{0x01});
            assertTrue(x.find(0x87).isEmpty());

            // Search criteria AND together: family 87 + activated 9F70 matches X, not T.
            byte[] matched = getStatus(bibo, null, TLV.of(0x87, new byte[]{family}), TLV.of(0x9F70, new byte[]{0x00, STATE_CL_ACTIVATED}));
            assertTrue(hasEntry(matched, X));
            assertFalse(hasEntry(matched, T));

            // 9F70 as a criterion ignores the first (lifecycle) byte; only the CL-state byte matters.
            assertTrue(hasEntry(getStatus(bibo, X, TLV.of(0x9F70, new byte[]{0x7F, STATE_CL_ACTIVATED})), X));

            // 5C naming only A6, which no match carries -> 6A88 (GPC v2.3.1 Amd C 3.11.3.3.1).
            byte[] df = TLV.encode(TLV.of(0x4F, AIDUtil.bytes(X)), tagList(0xA6));
            var err = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x00, df, 256));
            assertEquals(err.getSW(), 0x6A88);
        }

        // SET STATUS (F0) changes only the 9F70 CL-state byte, never the descriptive 88.
        try (var bibo = simFilter.connect()) {
            selectAID(bibo, CRS_AID);
            var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_DEACTIVATED, TLV.of(0x4F, AIDUtil.bytes(X)).encode()));
            assertEquals(resp.getSW(), 0x9000);
        }
        try (var bibo = simFilter.connect()) {
            selectAID(bibo, CRS_AID);
            var x = find61(getStatus(bibo, X), X);
            assertEquals(val(x, 0x9F70)[1], STATE_CL_DEACTIVATED);
            assertEquals(val(x, 0x88), new byte[]{0x01});
        }
    }

    // Privilege gates for setCLState and the install-time ContactlessActivation single-holder
    // rule (GPC v2.3.1 Amd C 7.1 + 7.2 + 8.1). Drives self (P1=03) and cross (P1=04) transitions.
    @Test
    public void privilegeGates() throws Exception {
        // 1. CRELTestApplet at T, no privileges:
        //   - self-ACTIVATE routes to CRS.processCLRequest (default allow) -> 9000 + EVENT_ACTIVATED.
        //   - self-DEACTIVATE needs no privilege (GPC v2.3.1 Amd C 7.2).
        //   - unknown state bytes -> 6982 (CRS only adjudicates EVENT_ACTIVATED).
        var simSelf = freshEngine();
        try (var bibo = simSelf.connect()) {
            installCRELTestApplet(openIsd(bibo));
        }
        try (var bibo = simSelf.connect()) {
            selectAID(bibo, T);
            var crsAllowed = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_SELF_SETCLSTATE, STATE_CL_ACTIVATED));
            assertEquals(crsAllowed.getSW(), 0x9000);
            assertEquals(crsAllowed.getData()[0], STATE_CL_ACTIVATED);

            // CRS-routed activation fires EVENT_ACTIVATED; T sees it on its own CLApplet selfLog.
            var selfDump = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, (byte) 0x05, 0x00, 256));
            assertEquals(selfDump.getSW(), 0x9000);
            byte[] selfData = selfDump.getData();
            assertTrue(selfData.length >= 3);
            short lastSelfEvent = (short) (((selfData[selfData.length - 3] & 0xFF) << 8) | (selfData[selfData.length - 2] & 0xFF));
            assertEquals(lastSelfEvent, EVENT_ACTIVATED);

            var allow = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_SELF_SETCLSTATE, STATE_CL_DEACTIVATED));
            assertEquals(allow.getSW(), 0x9000);
            assertEquals(allow.getData()[0], STATE_CL_DEACTIVATED);

            // Only ACTIVATED is CRS-mediated; unknown state bytes -> 6982 before the CRS hook.
            var probeBad = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_SELF_SETCLSTATE, 0x02));
            assertEquals(probeBad.getSW(), 0x6982);
            var probeNa = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_SELF_SETCLSTATE, 0xFF));
            assertEquals(probeNa.getSW(), 0x6982);
        }

        // 2. Self-ACTIVATE with ContactlessSelfActivation succeeds; EVENT_ACTIVATED fans out to
        // the host's CRELs. Observer t2 listens (originator-aware fan-out skips the host).
        var simSelfOK = new JavaCardEngine.Builder().build();
        var t2 = GPTestUtils.test_aid("020D");
        var t3 = GPTestUtils.test_aid("020E");
        GPTestUtils.load(simSelfOK, PKG, Map.of(T, CRELTestApplet.class, t2, CRELTestApplet.class, t3, CRELTestApplet.class));
        try (var bibo = simSelfOK.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(t2), gpAID(t2), EnumSet.noneOf(Privilege.class), new byte[0]);
            byte[] combined = TLV.encode(TLV.of(0xC9, new byte[]{0x00}), buildEf(false, t2));
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(T), gpAID(T), EnumSet.of(Privilege.ContactlessSelfActivation), combined);
            // GPCLRegistryEntry.setCLState: a self-caller holding ContactlessActivation self-activates
            // directly, never via the CRS (none is present here, so CRS routing would yield 6982).
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(t3), gpAID(t3), EnumSet.of(Privilege.ContactlessActivation), new byte[0]);
        }
        try (var bibo = simSelfOK.connect()) {
            selectAID(bibo, t3);
            var resp = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_SELF_SETCLSTATE, STATE_CL_ACTIVATED));
            assertEquals(resp.getSW(), 0x9000);
            assertEquals(resp.getData()[0], STATE_CL_ACTIVATED);
        }
        try (var bibo = simSelfOK.connect()) {
            selectAID(bibo, T);
            var resp = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_SELF_SETCLSTATE, STATE_CL_ACTIVATED));
            assertEquals(resp.getSW(), 0x9000);
            assertEquals(resp.getData()[0], STATE_CL_ACTIVATED);
        }
        try (var bibo = simSelfOK.connect()) {
            selectAID(bibo, t2);
            var dump = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_READ, 0x00, 256));
            assertEquals(dump.getSW(), 0x9000);
            byte[] data = dump.getData();
            // Record layout: event(2) | aid-len(1) | aid bytes | prev-null(1).
            int last = -1;
            int i = 0;
            while (i < data.length) {
                last = i;
                int aidLen = data[i + 2] & 0xFF;
                i += 3 + aidLen + 1;
            }
            assertTrue(last >= 0);
            short event = (short) (((data[last] & 0xFF) << 8) | (data[last + 1] & 0xFF));
            assertEquals(event, EVENT_ACTIVATED);
            int aidLen = data[last + 2] & 0xFF;
            byte[] aid = Arrays.copyOfRange(data, last + 3, last + 3 + aidLen);
            assertEquals(aid, AIDUtil.bytes(T));
            assertEquals(data[last + 3 + aidLen], (byte) 0x01); // prev-null flag
        }

        // 3. Cross-applet ACTIVATE needs ContactlessActivation (GPC v2.3.1 Amd C 7.1). Caller T has
        // GlobalRegistry but not ContactlessActivation -> 6982, X stays DEACTIVATED.
        var simCross = new JavaCardEngine.Builder().build();
        Libraries.load(simCross);
        GPTestUtils.load(simCross, PKG, Map.of(T, CRELTestApplet.class, X, GlobalPlatformTestApplet.class));
        try (var bibo = simCross.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(T), gpAID(T), EnumSet.of(Privilege.GlobalRegistry), new byte[0]);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(X), gpAID(X), EnumSet.noneOf(Privilege.class), new byte[0]);
        }
        try (var bibo = simCross.connect()) {
            selectAID(bibo, T);
            var resp = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_CROSS_SETCLSTATE, STATE_CL_ACTIVATED, AIDUtil.bytes(X)));
            assertEquals(resp.getSW(), 0x6982);
        }
        try (var bibo = simCross.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_DEACTIVATED);
        }

        // 4. Cross-applet ACTIVATE needs the privilege AND the target's acceptActivation() consent
        // (GPC v2.3.1 Amd C 7.1 + 8.2). Caller picks up ContactlessActivation via install-time TRANSFER.
        // X first refuses via its CLAppletActivationPolicy (6985), then consents -> 9000 + EVENT_ACTIVATED.
        var simCrossOK = new JavaCardEngine.Builder().build();
        var caller = GPTestUtils.test_aid("9999");
        GPTestUtils.load(simCrossOK, PKG, Map.of(T, CRELTestApplet.class, X, CRELTestApplet.class, caller, CRELTestApplet.class));
        try (var bibo = simCrossOK.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            installXWithParams(gp, buildEf(false, T));
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(caller), gpAID(caller),
                    EnumSet.of(Privilege.GlobalRegistry, Privilege.ContactlessActivation), new byte[0]);
        }
        // X's policy refuses (SET_CONFIG flag 0 = 00): cross-activation aborts, X stays DEACTIVATED.
        try (var bibo = simCrossOK.connect()) {
            selectAID(bibo, X);
            bibo.transmit(new CommandAPDU(CREL_CLA, INS_SET_CONFIG, 0x00, 0x00, new byte[]{0x00}));
        }
        try (var bibo = simCrossOK.connect()) {
            selectAID(bibo, caller);
            var refused = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_CROSS_SETCLSTATE, STATE_CL_ACTIVATED, AIDUtil.bytes(X)));
            assertEquals(refused.getSW(), 0x6985);
        }
        // X now consents (flag 0 = 01): the same cross-activation succeeds and fans EVENT_ACTIVATED to T.
        try (var bibo = simCrossOK.connect()) {
            selectAID(bibo, X);
            bibo.transmit(new CommandAPDU(CREL_CLA, INS_SET_CONFIG, 0x00, 0x00, new byte[]{0x01}));
        }
        try (var bibo = simCrossOK.connect()) {
            selectAID(bibo, caller);
            var resp = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_CROSS_SETCLSTATE, STATE_CL_ACTIVATED, AIDUtil.bytes(X)));
            assertEquals(resp.getSW(), 0x9000);
            assertEquals(resp.getData()[0], STATE_CL_ACTIVATED);
        }
        try (var bibo = simCrossOK.connect()) {
            var events = dumpCrelEvents(bibo);
            var last = events.get(events.size() - 1);
            assertEquals(eventOf(last), EVENT_ACTIVATED);
            assertEquals(targetOf(last), X);
        }

        // 5. Install-time semantics. ContactlessActivation is single-holder (GPC v2.3.1 Amd C 7.1):
        // INSTALL asking for it TRANSFERs from the planted CRS atomically. ContactlessSelfActivation
        // has no count limit (7.2). INSTALL with initial-activation 0x01 on an unprivileged applet
        // succeeds: install-time setCLState runs in SD context (8.3), bypassing both gates.
        var simInstall = new JavaCardEngine.Builder().build();
        Libraries.load(simInstall);
        GPTestUtils.load(simInstall, PKG, Map.of(X, GlobalPlatformTestApplet.class, X2, GlobalPlatformTestApplet.class));
        try (var bibo = simInstall.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(X), gpAID(X), EnumSet.of(Privilege.ContactlessActivation), new byte[0]);
            var reg = gp.getRegistry();
            var x = reg.allApplets().stream().filter(e -> e.getAID().equals(gpAID(X))).findFirst()
                    .orElseThrow(() -> new AssertionError("X must be in the registry after successful INSTALL"));
            var crs = reg.allApplets().stream().filter(e -> e.getAID().equals(gpAID(CRS_AID))).findFirst()
                    .orElseThrow(() -> new AssertionError("Planted CRS must still be in the registry"));
            assertTrue(x.hasPrivilege(Privilege.ContactlessActivation));
            assertFalse(crs.hasPrivilege(Privilege.ContactlessActivation));
        }
        try (var bibo = simInstall.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(X2), gpAID(X2), EnumSet.of(Privilege.ContactlessSelfActivation), new byte[0]);
        }

        var simInitActivation = freshEngine();
        try (var bibo = simInitActivation.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            installXWithParams(gp, buildEf(true, T));
        }
        try (var bibo = simInitActivation.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_ACTIVATED);
        }
    }

    // INSTALL all-or-nothing edge cases: CREL dedup (GPC v2.3.1 Amd C 3.8.3), A4 remove-from-empty
    // no-op (3.8.4), empty A1 list, and parse-time rollback on a reserved activation byte.
    @Test
    public void installTransactionAndIdempotence() throws Exception {
        // 1. Duplicate CREL AID in A3 adds the target once, fires CREL_ADDED + SELECTABLE
        // (GPC v2.3.1 Amd C 3.8.3).
        var simDup = freshEngine();
        try (var bibo = simDup.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            byte[] aidBytes = AIDUtil.bytes(T);
            var a3 = TLV.build(0xA3).add(0x4F, aidBytes).add(0x4F, aidBytes);
            var efBlock = TLV.build(0xEF).add(TLV.build(0xA1).add(a3));
            installXWithParams(gp, efBlock);
        }
        try (var bibo = simDup.connect()) {
            var events = dumpCrelEvents(bibo);
            assertEquals(events.size(), 2);
            assertEvent(events.get(0), EVENT_CREL_ADDED, X);
            assertEvent(events.get(1), EVENT_SELECTABLE, X);
        }

        // 2. A4 remove against an empty list is silent no-op (GPC v2.3.1 Amd C 3.8.4); X installs
        // DEACTIVATED.
        var simA4 = freshEngine();
        try (var bibo = simA4.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            byte[] aidBytes = AIDUtil.bytes(T);
            var efBlock = TLV.build(0xEF).add(TLV.build(0xA1).add(TLV.build(0xA4).add(0x4F, aidBytes)));
            installXWithParams(gp, efBlock);
        }
        try (var bibo = simA4.connect()) {
            var events = dumpCrelEvents(bibo);
            assertTrue(events.isEmpty());
        }
        try (var bibo = simA4.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_DEACTIVATED);
        }

        // 3. Empty CREL list under A1 succeeds; no CREL registered, observer records nothing.
        var simEmpty = freshEngine();
        try (var bibo = simEmpty.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            installXWithParams(gp, TLV.build(0xEF).add(0xA1, new byte[0]));
        }
        try (var bibo = simEmpty.connect()) {
            var events = dumpCrelEvents(bibo);
            assertTrue(events.isEmpty());
        }

        // 4. An initial-activation byte outside {0x00, 0x01} is rejected at parse BEFORE install commits:
        // registry unchanged, no CREL events fan out (even with an A3 add-list present). SW=6A80 (GPC
        // v2.3.1 Table 11-55). Reserved 0x02 and NON_ACTIVATABLE 0x80 both fail: Amd C 8.3 limits the
        // Initial Contactless Activation State to DEACTIVATED / ACTIVATED.
        var simRollback = freshEngine();
        try (var bibo = simRollback.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            var a1 = TLV.build(0xA1).add(TLV.build(0xA3).add(0x4F, AIDUtil.bytes(T)));
            for (byte bad : new byte[]{0x02, (byte) 0x80}) {
                var a0 = TLV.build(0xA0).add(0x81, new byte[]{bad});
                var efBlock = TLV.build(0xEF).add(a1).add(a0);
                var ex = expectThrows(GPException.class, () -> installXWithParams(gp, efBlock));
                assertEquals(ex.sw, 0x6A80);
            }
        }
        try (var bibo = simRollback.connect()) {
            selectAID(bibo, CRS_AID);
            byte[] body = getStatusAll(bibo);
            byte[] xBytes = AIDUtil.bytes(X);
            for (var entry : TLV.parse(body)) {
                var aidTlv = entry.find(0x4F).orElse(null);
                if (aidTlv != null) {
                    assertFalse(Arrays.equals(aidTlv.value(), xBytes));
                }
            }
        }
        try (var bibo = simRollback.connect()) {
            var events = dumpCrelEvents(bibo);
            assertTrue(events.isEmpty());
        }
    }

    @Test
    public void registryUpdateContactlessParams() throws Exception {
        // X is a CRELTestApplet here (freshEngine loads it at X), so it can read its own getInfo.
        var sim = freshEngine();

        // Install X: ACTIVATED, CREL list = T, Display Required = 00 (requires display).
        try (var bibo = sim.connect()) {
            var gp = openIsd(bibo);
            installCRELTestApplet(gp);
            var ef = TLV.build(0xEF)
                    .add(TLV.build(0xA0).add(0x81, new byte[]{STATE_CL_ACTIVATED}))
                    .add(TLV.build(0xA1)
                            .add(TLV.build(0xA3).add(0x4F, AIDUtil.bytes(T)))
                            .add(0x88, new byte[]{0x00}));
            installXWithParams(gp, ef);
        }
        try (var bibo = sim.connect()) {
            assertEquals(readDisplayRequired(bibo, X), 0x00);
        }

        // 1. Registry update with ONLY tag 88 -> 01 (GPC v2.3.1 11.5.2.3.5; Amd C 11.2: partial, per-tag
        //    update of a live Application). Display Required changes; nothing else sent.
        try (var bibo = sim.connect()) {
            var ef = TLV.build(0xEF).add(TLV.build(0xA1).add(0x88, new byte[]{0x01}));
            assertEquals(registryUpdate(openIsd(bibo), X, ef), 0x9000);
        }
        try (var bibo = sim.connect()) {
            assertEquals(readDisplayRequired(bibo, X), 0x01); // tag 88 updated
        }
        // GPC v2.3.1 Amd C 3.10.2 / 3.10.3: the User Interaction parameter change notifies X's CRELs (T).
        try (var bibo = sim.connect()) {
            var events = dumpCrelEvents(bibo);
            assertEvent(events.get(events.size() - 1), EVENT_DISPLAY_REQUIREMENT, X);
        }
        try (var bibo = sim.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_ACTIVATED); // A0/81 retained
        }

        // 2. CREL link retained: a CRS SET STATUS DEACTIVATED on X must still reach T's CREL log.
        try (var bibo = sim.connect()) {
            selectAID(bibo, CRS_AID);
            byte[] data = TLV.of(0x4F, AIDUtil.bytes(X)).encode();
            var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_DEACTIVATED, data));
            assertEquals(resp.getSW(), 0x9000);
        }
        try (var bibo = sim.connect()) {
            var events = dumpCrelEvents(bibo);
            assertEvent(events.get(events.size() - 1), EVENT_DEACTIVATED, X);
        }

        // 3. Registry update with ONLY tag 81 sets X's INITIAL Contactless Activation State (GPC v2.3.1
        //    Amd C 8.3 / Table 11-3); it does NOT touch the live CL state (that is SET STATUS / CRS). Set it
        //    to DEACTIVATED, differing from the install-time 01: X stays DEACTIVATED from step 2 either way.
        try (var bibo = sim.connect()) {
            var ef = TLV.build(0xEF).add(TLV.build(0xA0).add(0x81, new byte[]{STATE_CL_DEACTIVATED}));
            assertEquals(registryUpdate(openIsd(bibo), X, ef), 0x9000);
        }
        try (var bibo = sim.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_DEACTIVATED); // current state untouched by tag 81
        }
        try (var bibo = sim.connect()) {
            assertEquals(readDisplayRequired(bibo, X), 0x01); // tag 88 retained across an 81-only update
        }

        // 3b. The stored initial governs unlock (GPC v2.3.1 Amd C 8.1): lock X, then unlock; the OPEN
        //     re-applies the initial, which is DEACTIVATED here, so X does not re-activate.
        try (var bibo = sim.connect()) {
            assertEquals(setAppLifecycle(openIsd(bibo), X, APP_LOCKED), 0x9000);
        }
        // GPC v2.3.1 Amd C 8.1: a LOCKED Application cannot be activated; CRS SET STATUS refuses it (6320).
        try (var bibo = sim.connect()) {
            selectAID(bibo, CRS_AID);
            byte[] data = TLV.of(0x4F, AIDUtil.bytes(X)).encode();
            var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_SET_STATUS, P1_SET_AVAILABILITY, STATE_CL_ACTIVATED, data));
            assertEquals(resp.getSW(), 0x6320);
        }
        try (var bibo = sim.connect()) {
            assertEquals(setAppLifecycle(openIsd(bibo), X, APP_SELECTABLE), 0x9000);
        }
        try (var bibo = sim.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_DEACTIVATED); // initial=DEACTIVATED honored on unlock
        }

        // 3c. Flip the initial to ACTIVATED via registry update: the next unlock re-activates X (Amd C 8.1).
        try (var bibo = sim.connect()) {
            var gp = openIsd(bibo);
            var ef = TLV.build(0xEF).add(TLV.build(0xA0).add(0x81, new byte[]{STATE_CL_ACTIVATED}));
            assertEquals(registryUpdate(gp, X, ef), 0x9000);
            assertEquals(setAppLifecycle(gp, X, APP_LOCKED), 0x9000);
            assertEquals(setAppLifecycle(gp, X, APP_SELECTABLE), 0x9000);
        }
        try (var bibo = sim.connect()) {
            assertEquals(findClStateInGetStatus(bibo, X), STATE_CL_ACTIVATED); // initial=ACTIVATED re-applied on unlock
        }

        // 4. Zero-length 88 deletes the indicator (GPC v2.3.1 Amd C 11.2.3); getInfo -> 6A83.
        try (var bibo = sim.connect()) {
            var ef = TLV.build(0xEF).add(TLV.build(0xA1).add(0x88, new byte[0]));
            assertEquals(registryUpdate(openIsd(bibo), X, ef), 0x9000);
        }
        try (var bibo = sim.connect()) {
            selectAID(bibo, X);
            var resp = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, (byte) 0x06, 0x00, 256));
            assertEquals(resp.getSW(), 0x6A83); // SW_RECORD_NOT_FOUND
        }

        // 5. Unknown target AID -> 6A88 (GPC v2.3.1 9.4.2.1 existence check).
        try (var bibo = sim.connect()) {
            var ef = TLV.build(0xEF).add(TLV.build(0xA1).add(0x88, new byte[]{0x01}));
            assertEquals(registryUpdate(openIsd(bibo), AIDUtil.create("DEADBEEF00"), ef), 0x6A88);
        }
    }

    @Test
    public void openDefaultInitialActivation() throws Exception {
        var sim = freshEngine();
        try (var bibo = sim.connect()) {
            var gp = openIsd(bibo);
            // The ISD sets the OPEN default via an empty-AID INSTALL [for registry update] (GPC v2.3.1 Amd C 4.2),
            // then installs T with no contactless params.
            var ef = TLV.build(0xEF).add(TLV.build(0xA0).add(0x81, new byte[]{STATE_CL_ACTIVATED}));
            assertEquals(registryUpdateOpenDefault(gp, ef), 0x9000);
            installCRELTestApplet(gp);
        }
        // GPC v2.3.1 Amd C 8.3: T carried no tag 81, so it inherits the OPEN default and comes up ACTIVATED.
        try (var bibo = sim.connect()) {
            assertEquals(findClStateInGetStatus(bibo, T), STATE_CL_ACTIVATED);
        }
    }

    // Single-holder privilege lifecycle (GPC v2.3.1 6.6.2): TRANSFER on INSTALL, RESTORE to ISD
    // on DELETE. Exercises FinalApplication; CardReset/ContactlessActivation share the plumbing.
    @Test
    public void finalApplicationLifecycle() throws Exception {
        var sim = new JavaCardEngine.Builder().build();
        Libraries.load(sim);
        sim.loadApplet(PKG, X, GlobalPlatformTestApplet.class);

        // 1. Fresh card: the ISD holds FinalApplication by default (GPC v2.3.1 6.6.2).
        try (var bibo = sim.connect()) {
            var reg = openIsd(bibo).getRegistry();
            assertTrue(reg.getISD().orElseThrow().hasPrivilege(Privilege.FinalApplication));
        }

        // 2. INSTALL X with FinalApplication TRANSFERs the privilege from the ISD to X.
        try (var bibo = sim.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(X), gpAID(X),
                    EnumSet.of(Privilege.FinalApplication), new byte[0]);
            var reg = gp.getRegistry();
            var x = reg.allApplets().stream().filter(e -> e.getAID().equals(gpAID(X))).findFirst()
                    .orElseThrow(() -> new AssertionError("X must be in the registry after INSTALL"));
            assertTrue(x.hasPrivilege(Privilege.FinalApplication));
            assertFalse(reg.getISD().orElseThrow().hasPrivilege(Privilege.FinalApplication));
        }

        // 3. DELETE X RESTORES FinalApplication to the ISD (GPC v2.3.1 6.6.2: returns on delete).
        try (var bibo = sim.connect()) {
            var gp = openIsd(bibo);
            gp.deleteAID(gpAID(X), false);
            assertTrue(gp.getRegistry().getISD().orElseThrow().hasPrivilege(Privilege.FinalApplication));
        }
    }

    @Test
    public void crsImplicitSubscriptionAndOriginatorSuppress() throws Exception {
        // 1. Implicit subscription. CRSTestApplet at T with ContactlessActivation becomes the
        // effective CRS (TRANSFER, GPC v2.3.1 Amd C 7.1). X installs with NO CL params, so the
        // implicit-subscription path (3.10.3) is the only channel; exactly one event reaches T.
        // Fresh BIBO per phase: SELECTing T mid-session would break the next install.
        var sim1 = new JavaCardEngine.Builder().build();
        Libraries.load(sim1);
        GPTestUtils.load(sim1, PKG, Map.of(T, CRSTestApplet.class, X, GlobalPlatformTestApplet.class));
        try (var bibo = sim1.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(T), gpAID(T),
                    EnumSet.of(Privilege.ContactlessActivation, Privilege.GlobalRegistry), new byte[0]);
        }
        try (var bibo = sim1.connect()) {
            clearCrsLog(bibo);
        }
        try (var bibo = sim1.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(X), gpAID(X),
                    EnumSet.noneOf(Privilege.class), new byte[0]);
        }
        try (var bibo = sim1.connect()) {
            var events = dumpCrsEvents(bibo);
            assertEquals(events.size(), 1);
            assertEvent(events.get(0), EVENT_SELECTABLE, X);
        }

        // 2. Originator-suppress. CRS cross-activates X; as originator of EVENT_ACTIVATED it
        // receives no notification (GPC v2.3.1 Amd C 3.10.3).
        var sim2 = new JavaCardEngine.Builder().build();
        Libraries.load(sim2);
        GPTestUtils.load(sim2, PKG, Map.of(T, CRSTestApplet.class, X, GlobalPlatformTestApplet.class));
        try (var bibo = sim2.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(T), gpAID(T),
                    EnumSet.of(Privilege.ContactlessActivation, Privilege.GlobalRegistry), new byte[0]);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(X), gpAID(X),
                    EnumSet.noneOf(Privilege.class), new byte[0]);
        }
        try (var bibo = sim2.connect()) {
            clearCrsLog(bibo);
            var resp = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP,
                    (byte) 0x03, STATE_CL_ACTIVATED, AIDUtil.bytes(X)));
            assertEquals(resp.getSW(), 0x9000);
            assertEquals(resp.getData()[0], STATE_CL_ACTIVATED);
            var dump = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_READ, 0x00, 256));
            assertEquals(dump.getSW(), 0x9000);
            // CRS must NOT receive notifications it originated.
            assertEquals(dump.getData().length, 0);
        }

        // 3. Dedupe. X's CREL list names T (the CRS), so EVENT_SELECTABLE would reach T via both
        // per-applet fan-out (3.10.2) and implicit subscription (3.10.3); dispatcher collapses to
        // one. EVENT_CREL_ADDED rides notifyCRELListChange, unaffected, shows up once.
        var sim3 = new JavaCardEngine.Builder().build();
        Libraries.load(sim3);
        GPTestUtils.load(sim3, PKG, Map.of(T, CRSTestApplet.class, X, GlobalPlatformTestApplet.class));
        try (var bibo = sim3.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(T), gpAID(T),
                    EnumSet.of(Privilege.ContactlessActivation, Privilege.GlobalRegistry), new byte[0]);
        }
        try (var bibo = sim3.connect()) {
            clearCrsLog(bibo);
        }
        try (var bibo = sim3.connect()) {
            installXWithParams(openIsd(bibo), buildEf(false, T));
        }
        try (var bibo = sim3.connect()) {
            var events = dumpCrsEvents(bibo);
            // CRS on per-applet CREL list must NOT be double-notified for the same event.
            assertEquals(events.size(), 2);
            assertEvent(events.get(0), EVENT_CREL_ADDED, X);
            assertEvent(events.get(1), EVENT_SELECTABLE, X);
        }

        // 4. Self-originator suppress (GPC v2.3.1 Amd C 3.10.4). CRELTestApplet at T self-activates;
        // its own self-event log must NOT contain EVENT_ACTIVATED.
        var sim4 = new JavaCardEngine.Builder().build();
        sim4.loadApplet(PKG, T, CRELTestApplet.class);
        try (var bibo = sim4.connect()) {
            var gp = openIsd(bibo);
            gp.installAndMakeSelectable(gpAID(PKG), gpAID(T), gpAID(T),
                    EnumSet.of(Privilege.ContactlessSelfActivation), new byte[0]);
        }
        try (var bibo = sim4.connect()) {
            selectAID(bibo, T);
            // Clear both logs (drop the install-time EVENT_SELECTABLE).
            var clear = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, (byte) 0x01, 0x00, 0));
            assertEquals(clear.getSW(), 0x9000);
            var self = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP,
                    CREL_P1_SELF_SETCLSTATE, STATE_CL_ACTIVATED, 256));
            assertEquals(self.getSW(), 0x9000);
            assertEquals(self.getData()[0], STATE_CL_ACTIVATED);
            var selfLog = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP,
                    CREL_P1_READ_SELF, 0x00, 256));
            assertEquals(selfLog.getSW(), 0x9000);
            // Self-originated EVENT_ACTIVATED must NOT be self-delivered.
            assertEquals(selfLog.getData().length, 0);
        }
    }

    // SELECT CRSTestApplet at T, dump and parse its event log; same record shape as dumpCrelEvents.
    private static List<byte[]> dumpCrsEvents(BIBO bibo) {
        selectAID(bibo, T);
        var dump = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_READ, 0x00, 256));
        assertEquals(dump.getSW(), 0x9000);
        byte[] data = dump.getData();
        var records = new ArrayList<byte[]>();
        int i = 0;
        while (i < data.length) {
            int aidLen = data[i + 2] & 0xFF;
            int recLen = 2 + 1 + aidLen + 1;
            assertEquals(data[i + recLen - 1], (byte) 0x01); // prev-null flag
            records.add(Arrays.copyOfRange(data, i, i + recLen));
            i += recLen;
        }
        return records;
    }

    // Clear the CRS log (P1=0x01). Caller MUST use a fresh BIBO with no active GP session.
    private static void clearCrsLog(BIBO bibo) {
        selectAID(bibo, T);
        var clear = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, (byte) 0x01, 0x00, 0));
        assertEquals(clear.getSW(), 0x9000);
    }

    // ------------------- helpers ------------------- //

    // INSTALL [for registry update] (P1=0x40) over the open ISD SCP session. GPSession has no
    // registry-update method, so build the 6-field LV body (GPC v2.3.1 Table 11-46: SD AID | (empty) |
    // App AID | Privileges | Params | Token) and wrap via the public transmit(). Returns the SW.
    private static int registryUpdate(GPSession gp, AID target, TLV ef) {
        byte[] body = LV.encode(null, null, AIDUtil.bytes(target), null, ef.encode(), null);
        return gp.transmit(new CommandAPDU(0x80, 0xE6, 0x40, 0x00, body)).getSW();
    }

    // Empty-AID INSTALL [for registry update]: updates the OPEN-owned default Initial Contactless
    // Activation State (GPC v2.3.1 Amd C 8.3 / 4.2). Valid only on the ISD session.
    private static int registryUpdateOpenDefault(GPSession gp, TLV ef) {
        byte[] body = LV.encode(null, null, null, null, ef.encode(), null);
        return gp.transmit(new CommandAPDU(0x80, 0xE6, 0x40, 0x00, body)).getSW();
    }

    // SET STATUS [for application] (P1=0x40): set the target's life cycle state (data = target AID).
    private static int setAppLifecycle(GPSession gp, AID target, byte state) {
        return gp.transmit(new CommandAPDU(0x80, 0xF0, 0x40, state & 0xFF, AIDUtil.bytes(target))).getSW();
    }

    // SELECT the (CRELTestApplet) app and read its own Display Required Indicator (P1=0x06). Asserts 9000.
    private static int readDisplayRequired(BIBO bibo, AID app) {
        selectAID(bibo, app);
        var resp = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, (byte) 0x06, 0x00, 256));
        assertEquals(resp.getSW(), 0x9000);
        assertEquals(resp.getData().length, 1);
        return resp.getData()[0] & 0xFF;
    }

    // Fresh engine pre-loaded with both CRELTestApplet modules under a single PKG load file.
    private static JavaCardEngine freshEngine() {
        var sim = new JavaCardEngine.Builder().build();
        GPTestUtils.load(sim, PKG, Map.of(T, CRELTestApplet.class, X, CRELTestApplet.class));
        return sim;
    }

    // INSTALL CRELTestApplet at AID T with empty install params (no contactless TLVs).
    private static void installCRELTestApplet(GPSession gp) throws Exception {
        gp.installAndMakeSelectable(gpAID(PKG), gpAID(T), gpAID(T), EnumSet.noneOf(Privilege.class), new byte[0]);
    }

    // INSTALL host X with a (possibly empty) C9 block + caller-supplied EF block. Leading C9
    // stops GPSession.buildInstallData from re-wrapping the payload.
    private static void installXWithParams(GPSession gp, TLV efBlock) throws Exception {
        installAtAidWithParams(gp, X, efBlock);
    }

    // Generic install: instance AID == module AID, params = C9 (empty) || efBlock.
    private static void installAtAidWithParams(GPSession gp, AID instanceAid, TLV efBlock) throws Exception {
        byte[] combined = TLV.encode(TLV.of(0xC9, new byte[]{0x00}), efBlock);
        gp.installAndMakeSelectable(gpAID(PKG), gpAID(instanceAid), gpAID(instanceAid), EnumSet.noneOf(Privilege.class), combined);
    }

    // Build EF { [A0 { 81 01 01 }], A1 { A3 { 4F <crelTarget> } } }. The A0 wrapper around the
    // initial-activation tag is mandatory (GPC v2.3.1 Amd C Table 11-3).
    private static TLV buildEf(boolean includeActivation, AID crelTarget) {
        var a1 = TLV.build(0xA1).add(TLV.build(0xA3).add(0x4F, AIDUtil.bytes(crelTarget)));
        if (includeActivation) {
            var a0 = TLV.build(0xA0).add(0x81, new byte[]{0x01});
            return TLV.build(0xEF).add(a0).add(a1);
        }
        return TLV.build(0xEF).add(a1);
    }

    // Validate SELECT CRS FCI shape (GPC v2.3.1 Amd C Table 3-30) and return the counter bytes.
    private static byte[] parseUpdateCounter(byte[] fci) {
        var parsed = TLV.parse(fci);
        assertEquals(parsed.size(), 1);
        var template = parsed.get(0);
        assertEquals(template.tag(), Tag.ber(0x6F));
        var aidTlv = template.find(0x84).orElseThrow(() -> new AssertionError("FCI must carry tag 84 (AID)"));
        assertEquals(aidTlv.value(), AIDUtil.bytes(CRS_AID));
        var proprietary = template.find(0xA5).orElseThrow(() -> new AssertionError("FCI must carry tag A5 (proprietary template)"));
        var versionTlv = proprietary.find(0x9F08).orElseThrow(() -> new AssertionError("A5 must carry tag 9F08 (version)"));
        assertEquals(versionTlv.value(), new byte[]{0x01, 0x00});
        var counterTlv = proprietary.find(0x80).orElseThrow(() -> new AssertionError("A5 must carry tag 80 (Global Update Counter)"));
        return counterTlv.value();
    }

    // Send raw SELECT-by-AID and return the response data (FCI). Asserts SW=9000.
    private static byte[] selectAID(BIBO bibo, AID aid) {
        var r = bibo.transmit(new CommandAPDU(0x00, 0xA4, 0x04, 0x00, AIDUtil.bytes(aid), 256));
        assertEquals(r.getSW(), 0x9000);
        return r.getData();
    }

    // SELECT CRELTestApplet at T, dump its CREL event ring, return raw records. Layout:
    // event-hi | event-lo | aid-len | aid bytes | prev-null-flag (asserted inline).
    private static List<byte[]> dumpCrelEvents(BIBO bibo) {
        selectAID(bibo, T);
        var dump = bibo.transmit(new CommandAPDU(CREL_CLA, CREL_INS_DUMP, CREL_P1_READ, 0x00, 256));
        assertEquals(dump.getSW(), 0x9000);
        byte[] data = dump.getData();
        var records = new ArrayList<byte[]>();
        int i = 0;
        while (i < data.length) {
            int aidLen = data[i + 2] & 0xFF;
            int recLen = 2 + 1 + aidLen + 1;
            assertEquals(data[i + recLen - 1], (byte) 0x01); // prev-null flag
            records.add(Arrays.copyOfRange(data, i, i + recLen));
            i += recLen;
        }
        return records;
    }

    private static short eventOf(byte[] rec) {
        return (short) (((rec[0] & 0xFF) << 8) | (rec[1] & 0xFF));
    }

    private static AID targetOf(byte[] rec) {
        int aidLen = rec[2] & 0xFF;
        return aidLen == 0 ? null : AIDUtil.create(Arrays.copyOfRange(rec, 3, 3 + aidLen));
    }

    // GET STATUS with the '4F 00' match-all filter. Caller must have already SELECTed the CRS.
    private static byte[] getStatusAll(BIBO bibo) {
        return getStatus(bibo, TLV.of(0x4F, new byte[0]).encode());
    }

    // GET STATUS with the given command data field, reassembling 6310 continuations. SW asserted 9000.
    // Caller must have already SELECTed the CRS.
    private static byte[] getStatus(BIBO bibo, byte[] dataField) {
        var resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x00, dataField, 256));
        var assembled = new ByteArrayOutputStream();
        assembled.writeBytes(resp.getData());
        while (resp.getSW() == 0x6310) {
            resp = bibo.transmit(new CommandAPDU(CRS_CLA, INS_GET_STATUS, P1_GET_APPLICATIONS, 0x01, dataField, 256));
            assembled.writeBytes(resp.getData());
        }
        assertEquals(resp.getSW(), 0x9000);
        return assembled.toByteArray();
    }

    // GET STATUS for a 4F filter (null = match all) plus optional extra qualifiers (5C / search criteria).
    private static byte[] getStatus(BIBO bibo, AID filter, TLV... more) {
        var tlvs = new ArrayList<TLV>();
        tlvs.add(TLV.of(0x4F, filter == null ? new byte[0] : AIDUtil.bytes(filter)));
        tlvs.addAll(Arrays.asList(more));
        return getStatus(bibo, TLV.encode(tlvs));
    }

    // A 5C tag list from the given tags (bare concatenation, multi-byte tags expanded).
    private static TLV tagList(int... tags) {
        var out = new ByteArrayOutputStream();
        for (int t : tags) {
            out.writeBytes(Tag.ber(t).bytes());
        }
        return TLV.of(0x5C, out.toByteArray());
    }

    // The value of a (required) data object inside a 61 template.
    private static byte[] val(TLV entry, int tag) {
        return entry.find(tag).orElseThrow(() -> new AssertionError("tag " + Integer.toHexString(tag) + " missing")).value();
    }

    // Locate the 61 template for an AID in a GET STATUS body.
    private static Optional<TLV> entryFor(byte[] body, AID target) {
        byte[] want = AIDUtil.bytes(target);
        for (var e : TLV.parse(body)) {
            var aid = e.find(0x4F).orElse(null);
            if (aid != null && Arrays.equals(aid.value(), want)) {
                return Optional.of(e);
            }
        }
        return Optional.empty();
    }

    private static TLV find61(byte[] body, AID target) {
        return entryFor(body, target).orElseThrow(() -> new AssertionError("GET STATUS did not return an entry for " + target));
    }

    private static boolean hasEntry(byte[] body, AID target) {
        return entryFor(body, target).isPresent();
    }

    // Find the given AID's GET STATUS entry; return its clState byte (2nd byte of 9F70).
    private static byte findClStateInGetStatus(BIBO bibo, AID target) {
        var v = findEntryInGetStatus(bibo, target).find(0x9F70)
                .orElseThrow(() -> new AssertionError("9F70 missing from 61 record")).value();
        // 9F70 must be 2 bytes (lifecycle + clState).
        assertEquals(v.length, 2);
        return v[1];
    }

    // The per-Application Update Counter (tag 80) reported for an entry in GET STATUS.
    private static int findUpdateCounterInGetStatus(BIBO bibo, AID target) {
        var v = findEntryInGetStatus(bibo, target).find(0x80)
                .orElseThrow(() -> new AssertionError("80 missing from 61 record")).value();
        assertEquals(v.length, 2);
        return ((v[0] & 0xFF) << 8) | (v[1] & 0xFF);
    }

    private static TLV findEntryInGetStatus(BIBO bibo, AID target) {
        selectAID(bibo, CRS_AID);
        byte[] targetBytes = AIDUtil.bytes(target);
        for (var entry : TLV.parse(getStatusAll(bibo))) {
            assertEquals(entry.tag(), Tag.ber(0x61));
            var aidTlv = entry.find(0x4F).orElse(null);
            if (aidTlv != null && Arrays.equals(aidTlv.value(), targetBytes)) {
                return entry;
            }
        }
        throw new AssertionError("GET STATUS did not return an entry for " + target);
    }

    // Assert a recorded CREL event matches the expected event short and target AID.
    private static void assertEvent(byte[] rec, short expectedEvent, AID expectedTarget) {
        assertEquals(eventOf(rec), expectedEvent);
        var target = targetOf(rec);
        assertNotNull(target);
        assertEquals(target, expectedTarget);
    }

}
