// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package com.licel.jcardsim.samples;

import javacard.framework.*;

// Refuses selection: select() returns false
public class UnselectableApplet extends Applet {
    public static boolean selectedCalled;

    private final byte[] array = new byte[12];

    @SuppressWarnings("unused")
    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new UnselectableApplet().register();
    }

    @Override
    public boolean select() {
        selectedCalled = true;
        return false;
    }

    @Override
    public void process(APDU apdu) throws ISOException {
    }
}
