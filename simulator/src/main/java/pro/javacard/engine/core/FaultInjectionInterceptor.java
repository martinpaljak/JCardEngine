// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.core;

import org.objectweb.asm.*;
import org.objectweb.asm.commons.InstructionAdapter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

// Instead of mutating a class based on pre-defined configuration, we load all interesting locations with bytecode, that call
// back to mothership to ask for "should I fail or not". This means that there is just a single and deterministic version
// of the class file, which makes JaCoCo visualizer happy, and we get "free" code coverage report with line coverage.
public class FaultInjectionInterceptor extends ClassVisitor {
    private static final Logger log = LoggerFactory.getLogger(FaultInjectionInterceptor.class);

    private String currentClassName;
    private boolean isInterface = false;

    public FaultInjectionInterceptor(ClassVisitor classVisitor) {
        super(Opcodes.ASM9, classVisitor);
    }

    @Override
    public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
        this.currentClassName = name;
        this.isInterface = (access & Opcodes.ACC_INTERFACE) != 0;
        super.visit(version, access, name, signature, superName, interfaces);
    }

    @Override
    public MethodVisitor visitMethod(int access, String name, String descriptor,
                                     String signature, String[] exceptions) {
        MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);

        log.trace("visitMethod called: class={}, method={}, isInterface={}", currentClassName, name, isInterface);

        // Don't instrument interfaces or static initializers
        if (isInterface || name.equals("<clinit>")) {
            return mv;
        }

        return new FaultInjectionMethodVisitor(mv, currentClassName);
    }

    private static class FaultInjectionMethodVisitor extends MethodVisitor {
        private final String className;
        private final InstructionAdapter asm;
        private int currentLine = -1;

        public FaultInjectionMethodVisitor(MethodVisitor methodVisitor, String className) {
            super(Opcodes.ASM9, methodVisitor);
            this.className = className;
            this.asm = new InstructionAdapter(methodVisitor);
        }

        @Override
        public void visitLineNumber(int line, Label start) {
            this.currentLine = line;
            super.visitLineNumber(line, start);
        }

        @Override
        public void visitJumpInsn(int opcode, Label label) {
            // Only intercept conditional jumps on a known line
            if (isConditionalJump(opcode) && flippable()) {
                injectConditionalFlip(opcode, label);
            } else {
                super.visitJumpInsn(opcode, label);
            }
        }

        private boolean flippable() {
            return currentLine >= 0;
        }

        private boolean isConditionalJump(int opcode) {
            return opcode == Opcodes.IFEQ || opcode == Opcodes.IFNE ||
                    opcode == Opcodes.IFLT || opcode == Opcodes.IFGE ||
                    opcode == Opcodes.IFGT || opcode == Opcodes.IFLE ||
                    opcode == Opcodes.IF_ICMPEQ || opcode == Opcodes.IF_ICMPNE ||
                    opcode == Opcodes.IF_ICMPLT || opcode == Opcodes.IF_ICMPGE ||
                    opcode == Opcodes.IF_ICMPGT || opcode == Opcodes.IF_ICMPLE ||
                    opcode == Opcodes.IF_ACMPEQ || opcode == Opcodes.IF_ACMPNE ||
                    opcode == Opcodes.IFNULL || opcode == Opcodes.IFNONNULL;
        }

        private void injectConditionalFlip(int opcode, Label label) {
            log.trace("Injecting conditional flip {}:{} for opcode {}", className, currentLine, opcode);

            // Strategy: Evaluate condition to boolean, XOR with Simulator.__branch_flip(class, line), then jump

            // Step 1: Evaluate original condition to boolean (0 or 1)
            Label trueLabel = new Label();
            Label evalEnd = new Label();

            super.visitJumpInsn(opcode, trueLabel);
            super.visitInsn(Opcodes.ICONST_0); // false
            super.visitJumpInsn(Opcodes.GOTO, evalEnd);
            super.visitLabel(trueLabel);
            super.visitInsn(Opcodes.ICONST_1); // true
            super.visitLabel(evalEnd);

            // Step 2: XOR with __branch_flip(class, currentLine)
            super.visitLdcInsn(Type.getObjectType(className));
            asm.iconst(currentLine);
            super.visitMethodInsn(Opcodes.INVOKESTATIC, BytecodeUtils.SIMULATOR, "__branch_flip", "(Ljava/lang/Class;I)Z", false);
            super.visitInsn(Opcodes.IXOR);   // XOR: flips result if fault is enabled

            // Step 3: Jump based on XORed result
            super.visitJumpInsn(Opcodes.IFNE, label);
        }

        @Override
        public void visitTableSwitchInsn(int min, int max, Label dflt, Label... labels) {
            injectSwitchFlip();
            super.visitTableSwitchInsn(min, max, dflt, labels);
        }

        @Override
        public void visitLookupSwitchInsn(Label dflt, int[] keys, Label[] labels) {
            injectSwitchFlip();
            super.visitLookupSwitchInsn(dflt, keys, labels);
        }

        // Add __switch_flip(class, currentLine) to the switch value
        private void injectSwitchFlip() {
            if (!flippable()) {
                return;
            }
            log.trace("Injecting switch flip at {}:{}", className, currentLine);
            super.visitLdcInsn(Type.getObjectType(className));
            asm.iconst(currentLine);
            super.visitMethodInsn(Opcodes.INVOKESTATIC, BytecodeUtils.SIMULATOR, "__switch_flip", "(Ljava/lang/Class;I)I", false);
            super.visitInsn(Opcodes.IADD);   // value + offset
        }
    }
}
