// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.testapplets;

import com.licel.jcardsim.utils.AIDUtil;
import javacard.framework.AID;
import pro.javacard.engine.JavaCardEngine;
import pro.javacard.engine.testapplets.testlib.TestLibrary;

import java.util.List;
import java.util.Map;

// Host side: the library CAP files the test applets import
public final class Libraries {
    public static final AID TESTLIB = AIDUtil.create("F0746573746C6962");

    private Libraries() {
    }

    // Loads the testlib library CAP file, which GlobalPlatformTestApplet imports
    public static void load(JavaCardEngine sim) {
        sim.load(TESTLIB, List.of(TestLibrary.class.getPackage()), Map.of());
    }
}
