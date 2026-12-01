// SPDX-FileCopyrightText: 2025 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.core;

import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

// Replaces each new byte[], short[] and boolean[] with a Simulator.__allocate hook that also gets the class
// and the line of the allocation, -1 without debug info. Sets the magic "jcardengine" flag to true.
public class MemoryAllocationInterceptor extends ClassVisitor {
    private static final Logger log = LoggerFactory.getLogger(MemoryAllocationInterceptor.class);

    private String className;

    public MemoryAllocationInterceptor(ClassVisitor classVisitor) {
        super(Opcodes.ASM9, classVisitor);
    }

    @Override
    public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
        // The hooks get the class with ldc of a class constant, which needs class file version 49 (JVMS 4.4.1).
        // Older Java Card SDKs compile for 45 to 47; 49 still needs no stack map frames.
        super.visit((version & 0xFFFF) < Opcodes.V1_5 ? Opcodes.V1_5 : version, access, name, signature, superName, interfaces);
        this.className = name;
    }

    // Feature: set the magic flag in any class to true
    // TODO: feature flag for this
    @Override
    public FieldVisitor visitField(int access, String name, String descriptor,
                                   String signature, Object value) {
        // Check if this is a "public static boolean jcardengine" field
        if (name.equals("jcardengine") &&
                descriptor.equals("Z") &&
                (access & Opcodes.ACC_PUBLIC) != 0 &&
                (access & Opcodes.ACC_STATIC) != 0) {
            log.info("Setting magic jcardengine field to true");
            // Force the value to true (represented as 1 for boolean)
            return super.visitField(access, name, descriptor, signature, 1);
        }
        return super.visitField(access, name, descriptor, signature, value);
    }

    @Override
    public MethodVisitor visitMethod(int access, String name, String descriptor,
                                     String signature, String[] exceptions) {
        MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
        return new ByteArrayMethodVisitor(mv, className);
    }

    private static class ByteArrayMethodVisitor extends MethodVisitor {
        private final String className;
        private int line = -1;

        public ByteArrayMethodVisitor(MethodVisitor methodVisitor, String className) {
            super(Opcodes.ASM9, methodVisitor);
            this.className = className;
        }

        @Override
        public void visitLineNumber(int line, Label start) {
            super.visitLineNumber(line, start);
            this.line = line;
        }

        @Override
        public void visitIntInsn(int opcode, int operand) {
            if (opcode == Opcodes.NEWARRAY) {
                String method = null;
                String desc = null;
                if (operand == Opcodes.T_BYTE) {
                    method = "__allocate_bytes";
                    desc = "[B";
                } else if (operand == Opcodes.T_BOOLEAN) {
                    method = "__allocate_booleans";
                    desc = "[Z";
                } else if (operand == Opcodes.T_SHORT) {
                    method = "__allocate_shorts";
                    desc = "[S";
                }

                if (method != null) {
                    log.trace("Intercepting new array {}", method);
                    super.visitLdcInsn(Type.getObjectType(className));
                    super.visitLdcInsn(line);
                    super.visitMethodInsn(Opcodes.INVOKESTATIC, BytecodeUtils.SIMULATOR, method, "(ILjava/lang/Class;I)" + desc, false);
                    return;
                }
            }
            super.visitIntInsn(opcode, operand);
        }
    }
}
