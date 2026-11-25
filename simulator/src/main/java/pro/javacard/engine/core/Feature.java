// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.core;

// Class mangling features: what gets injected into applet classes at load time
public enum Feature {
    TRACE,
    CALLS,
    // Executed instruction counts in CALLS, for the trace and count views
    EXECUTED,
    FAULTY
}
