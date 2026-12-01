// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.core;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.security.SecureClassLoader;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * The class loader of one card. It holds its own copy of every class in the packages of the loaded CAP files, so
 * each card has one set of static fields for its applet and library packages (JCRE 6.1.6). The copies are
 * bytecode-transformed as they load.
 */
// TODO: one loader per card: statics outlive a package DELETE (JCRE 11.3.4.3)
public final class IsolatingClassReloader extends SecureClassLoader {
    private static final Logger log = LoggerFactory.getLogger(IsolatingClassReloader.class);

    private final Set<String> isolated = new HashSet<>();
    final EnumSet<Feature> features;

    // Puts the packages of a loaded CAP file on the card: from now on this loader holds its own copy of their classes
    public void isolate(Collection<Package> packages) {
        packages.forEach(p -> isolated.add(p.getName()));
    }

    public boolean isolated(Package pkg) {
        return isolated.contains(pkg.getName());
    }

    // Like a CAP file whose import is missing: the packages the applet reaches that are not on the card, by name
    public List<String> missingPackages(Class<?> applet) {
        return DependencyAnalyzer.getCardPackages(applet).stream().filter(p -> !isolated.contains(p)).toList();
    }

    public IsolatingClassReloader(ClassLoader parent, EnumSet<Feature> features) {
        super("isolating", parent);
        this.features = EnumSet.copyOf(features);
    }

    boolean isolates(String type) {
        // Array types have package "", same as default-package applets
        if (type.startsWith("[")) {
            return false;
        }
        return isolated.contains(pkgname(type.replace('/', '.')));
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        log.trace("Loading class {}", name);
        // Force reload of target classes instead of delegating to parent
        if (isolates(name)) {
            Class<?> clazz = findLoadedClass(name);
            if (clazz == null) {
                log.trace("{} isolating {}", System.identityHashCode(this), name);
                clazz = findClass(name);
            } else {
                log.trace("{} re-using  {}", System.identityHashCode(this), name);
            }
            if (resolve) {
                resolveClass(clazz);
            }
            return clazz;
        } else {
            // Default behaviour is to try the parent loader first, and then this
            var r = super.loadClass(name, resolve);
            log.trace("{} loaded from {}", name, getParent().getName());
            return r;
        }
    }

    private byte[] getClassBytes(String name) throws IOException {
        String path = name.replace('.', '/') + ".class";
        try (InputStream is = getResourceAsStream(path)) {
            if (is == null) {
                return null;
            }
            return is.readAllBytes();
        }
    }

    @Override
    protected Class<?> findClass(String name) throws ClassNotFoundException {
        try {
            // Get the original class
            var orig = getParent().loadClass(name);
            log.trace("{} defined in {}", name, orig.getProtectionDomain().getCodeSource().getLocation());

            // Load the class bytecode
            byte[] classBytes = getClassBytes(name);
            if (classBytes == null) {
                log.error("Could not load bytecode of {}", name);
                throw new ClassNotFoundException("Could not re-load bytecode for " + name + " from " + getParent().getName());
            }
            log.trace("Transforming {}", name);
            // Transform the class to intercept byte array allocations
            byte[] transformedBytes = BytecodeUtils.transform(classBytes, this);
            return defineClass(name, transformedBytes, 0, transformedBytes.length, orig.getProtectionDomain());
        } catch (Exception e) {
            throw new ClassNotFoundException("Failed to load and transform class: " + name, e);
        }
    }

    public static String pkgname(String className) {
        if (className == null || className.isEmpty()) {
            return "";
        }
        int lastDot = className.lastIndexOf('.');
        if (lastDot == -1) {
            return "";
        }
        return className.substring(0, lastDot);
    }
}
