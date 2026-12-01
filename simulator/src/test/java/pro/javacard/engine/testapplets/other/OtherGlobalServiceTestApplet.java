// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.testapplets.other;

import pro.javacard.engine.testapplets.GlobalServiceTestApplet;

// GlobalServiceTestApplet from another package, so it goes in another CAP file and context
public final class OtherGlobalServiceTestApplet extends GlobalServiceTestApplet {
    public static void install(byte[] p, short off, byte len) {
        new OtherGlobalServiceTestApplet().register(p, (short) (off + 1), p[off]);
    }
}
