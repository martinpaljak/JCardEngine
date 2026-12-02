// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.faulty;

import java.util.LinkedHashMap;
import java.util.Map;

public record FaultyConfig(
        Map<Integer, Map<String, Map<Integer, FaultType>>> step,
        Map<String, Map<String, Map<Integer, FaultType>>> apdu) {

    public FaultyConfig {
        step = step == null ? Map.of() : Map.copyOf(step);
        apdu = apdu == null ? Map.of() : Map.copyOf(apdu);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private final Map<Integer, Map<String, Map<Integer, FaultType>>> steps = new LinkedHashMap<>();
        private final Map<String, Map<String, Map<Integer, FaultType>>> apdus = new LinkedHashMap<>();

        public Builder faultyAt(int step, String className, int line) {
            return faultyAt(step, className, line, FaultType.SKIP);
        }

        public Builder faultyAt(int step, Class<?> clazz, int line) {
            return faultyAt(step, clazz.getName(), line, FaultType.SKIP);
        }

        public Builder faultyAt(int step, String className, int line, FaultType type) {
            steps.computeIfAbsent(step, k -> new LinkedHashMap<>())
                    .computeIfAbsent(className, k -> new LinkedHashMap<>())
                    .put(line, type);
            return this;
        }

        public Builder faultyAt(int step, Class<?> clazz, int line, FaultType type) {
            return faultyAt(step, clazz.getName(), line, type);
        }

        public Builder faultyAt(String apduPattern, String className, int line) {
            return faultyAt(apduPattern, className, line, FaultType.SKIP);
        }

        public Builder faultyAt(String apduPattern, Class<?> clazz, int line) {
            return faultyAt(apduPattern, clazz.getName(), line, FaultType.SKIP);
        }

        public Builder faultyAt(String apduPattern, String className, int line, FaultType type) {
            apdus.computeIfAbsent(apduPattern, k -> new LinkedHashMap<>())
                    .computeIfAbsent(className, k -> new LinkedHashMap<>())
                    .put(line, type);
            return this;
        }

        public Builder faultyAt(String apduPattern, Class<?> clazz, int line, FaultType type) {
            return faultyAt(apduPattern, clazz.getName(), line, type);
        }

        public FaultyConfig build() {
            return new FaultyConfig(steps, apdus);
        }
    }

    public Map<String, Map<Integer, FaultType>> getFaults(int stepNumber, byte[] apduBytes) {
        Map<String, Map<Integer, FaultType>> result = new LinkedHashMap<>();

        // Match by step number
        if (step.containsKey(stepNumber)) {
            mergeFaults(result, step.get(stepNumber));
        }

        // Match by APDU pattern
        for (var entry : apdu.entrySet()) {
            if (matchesApduPattern(entry.getKey(), apduBytes)) {
                mergeFaults(result, entry.getValue());
            }
        }

        return result;
    }

    private void mergeFaults(Map<String, Map<Integer, FaultType>> target, Map<String, Map<Integer, FaultType>> source) {
        for (var classEntry : source.entrySet()) {
            target.merge(classEntry.getKey(), new LinkedHashMap<>(classEntry.getValue()),
                    (existing, incoming) -> {
                        existing.putAll(incoming);
                        return existing;
                    });
        }
    }

    private boolean matchesApduPattern(String pattern, byte[] apduBytes) {
        var regex = pattern.toUpperCase().replace("X", ".") + ".*";
        var hex = new StringBuilder();
        for (var b : apduBytes) {
            hex.append(String.format("%02X", b & 0xFF));
        }
        return hex.toString().matches(regex);
    }
}
