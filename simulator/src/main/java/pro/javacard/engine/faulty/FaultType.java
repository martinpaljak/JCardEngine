// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.faulty;

// What a fault does at a line. The engine flips the branch for each of them.
public enum FaultType {
    EXCEPTION, SKIP, MUTATE
}
