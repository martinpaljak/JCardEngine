// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.core;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

// What an engine does with the calls its instrumented applet code makes: one view, picked by jcardengine.calls.
// The output gets one block of lines at a time: a single line, or a report as its header and entries.
// file is null and line 0 for a class without debug info.
public interface CallLog {

    enum Mode {
        TRACE,
        COUNT,
        STREAM
    }

    static CallLog of(Mode mode, Consumer<List<String>> output) {
        return switch (mode) {
            case TRACE -> new Trace(output);
            case COUNT -> new Count(output);
            case STREAM -> new Stream(output);
        };
    }

    // An applet method is entered. The invocation hands the returned token back with each block it runs.
    int enter(String file, int line, String label);

    // A call into the JavaCard API or a new
    void call(String file, int line, String label);

    // A call from applet code into applet code; the callee records its own entry
    default void site(String file, int line, String label) {
    }

    // The invocation with this token ran n instructions of its own code
    default void ran(int token, int n) {
    }

    // The engine call is over
    default void report() {
    }

    private static String text(String file, int line, String text) {
        return file == null || line == 0 ? text : file + ":" + line + " " + text;
    }

    // Each call goes out the moment it runs
    final class Stream implements CallLog {
        private final Consumer<List<String>> output;

        private Stream(Consumer<List<String>> output) {
            this.output = output;
        }

        @Override
        public int enter(String file, int line, String label) {
            call(file, line, label);
            return 0;
        }

        @Override
        public void call(String file, int line, String label) {
            output.accept(List.of(text(file, line, label)));
        }

        @Override
        public void site(String file, int line, String label) {
            output.accept(List.of(text(file, line, "-> " + label)));
        }
    }

    // Every call in order, one report per engine call. The token of an invocation is the index of its entry line.
    final class Trace implements CallLog {
        private final Consumer<List<String>> output;
        private final List<String> lines = new ArrayList<>();
        private final Map<Integer, Integer> executed = new HashMap<>();

        private Trace(Consumer<List<String>> output) {
            this.output = output;
        }

        @Override
        public int enter(String file, int line, String label) {
            call(file, line, label);
            return lines.size() - 1;
        }

        @Override
        public void call(String file, int line, String label) {
            lines.add(text(file, line, label));
        }

        @Override
        public void site(String file, int line, String label) {
            lines.add(text(file, line, "-> " + label));
        }

        @Override
        public void ran(int token, int n) {
            executed.merge(token, n, Integer::sum);
        }

        @Override
        public void report() {
            if (!lines.isEmpty()) {
                List<String> block = new ArrayList<>(List.of("calls:"));
                for (int i = 0; i < lines.size(); i++) {
                    block.add(executed.containsKey(i) ? lines.get(i) + " " + executed.get(i) : lines.get(i));
                }
                lines.clear();
                executed.clear();
                output.accept(block);
            }
        }
    }

    // Totals per distinct call, one report per engine call; memory does not grow with the number of calls.
    // The token of an invocation is the index of its method's total.
    final class Count implements CallLog {
        private static final class Total {
            private final int token;
            private int calls;
            private int executed;

            private Total(int token) {
                this.token = token;
            }
        }

        private final Consumer<List<String>> output;
        private final Map<String, Total> totals = new HashMap<>();
        private final List<Total> tokens = new ArrayList<>();

        private Count(Consumer<List<String>> output) {
            this.output = output;
        }

        private Total total(String label) {
            return totals.computeIfAbsent(label, k -> {
                var total = new Total(tokens.size());
                tokens.add(total);
                return total;
            });
        }

        @Override
        public int enter(String file, int line, String label) {
            var total = total(label);
            total.calls++;
            return total.token;
        }

        @Override
        public void call(String file, int line, String label) {
            total(label).calls++;
        }

        @Override
        public void ran(int token, int n) {
            if (token < tokens.size()) {
                tokens.get(token).executed += n;
            }
        }

        @Override
        public void report() {
            if (!totals.isEmpty()) {
                List<String> block = new ArrayList<>(List.of("counts:"));
                totals.entrySet().stream()
                        .sorted(Comparator.comparing((Map.Entry<String, Total> e) -> -e.getValue().calls).thenComparing(Map.Entry::getKey))
                        .map(e -> e.getValue().calls + " " + e.getKey() + (e.getValue().executed > 0 ? " " + e.getValue().executed : ""))
                        .forEach(block::add);
                totals.clear();
                tokens.clear();
                output.accept(block);
            }
        }
    }
}
