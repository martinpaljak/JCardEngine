// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.core;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

// Finds what an applet is on a card, from the bytecode of its classes
public final class DependencyAnalyzer {
    // Name spaces of the platform API: code that is on the card before any applet
    private static final List<String> PLATFORM = List.of("java/", "javacard/", "javacardx/", "org/globalplatform/");

    private DependencyAnalyzer() {
    }

    // The applet's own package and every package it reaches, directly or through another of these
    // packages, that is not platform API. A class without a class file counts with its package.
    public static Set<String> getCardPackages(Class<?> applet) {
        Set<String> packages = new TreeSet<>();
        Set<String> seen = new HashSet<>();
        Deque<String> todo = new ArrayDeque<>(List.of(applet.getName().replace('.', '/')));
        // ASM hands every type name a class file mentions to the remapper
        var references = new Remapper(Opcodes.ASM9) {
            @Override
            public String map(String type) {
                todo.push(type);
                return type;
            }
        };
        while (!todo.isEmpty()) {
            String type = todo.pop();
            if (PLATFORM.stream().anyMatch(type::startsWith) || !seen.add(type)) {
                continue;
            }
            packages.add(type.substring(0, Math.max(type.lastIndexOf('/'), 0)).replace('/', '.'));
            try (InputStream is = applet.getClassLoader().getResourceAsStream(type + ".class")) {
                if (is != null) {
                    new ClassReader(is).accept(new ClassRemapper(new ClassWriter(0), references), ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        return packages;
    }
}
