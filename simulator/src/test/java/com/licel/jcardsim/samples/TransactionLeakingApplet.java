// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package com.licel.jcardsim.samples;

import javacard.framework.*;

// Returns true from select() while leaving an applet-initiated transaction
// open - the JCRE must treat this as a selection failure.
public class TransactionLeakingApplet extends Applet {
    @SuppressWarnings("unused")
    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new TransactionLeakingApplet().register();
    }

    @Override
    public boolean select() {
        JCSystem.beginTransaction();
        return true;
    }

    @Override
    public void process(APDU apdu) throws ISOException {
    }
}
