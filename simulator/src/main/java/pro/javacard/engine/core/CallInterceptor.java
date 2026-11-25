// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: Apache-2.0
package pro.javacard.engine.core;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.Arrays;
import java.util.stream.Collectors;

final class CallInterceptor extends ClassVisitor {
    private final IsolatingClassReloader loader;
    private final boolean executed;
    private String type;
    private String source;

    CallInterceptor(ClassVisitor classVisitor, IsolatingClassReloader loader) {
        super(Opcodes.ASM9, classVisitor);
        this.loader = loader;
        this.executed = loader.features.contains(Feature.EXECUTED);
    }

    @Override
    public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
        super.visit(version, access, name, signature, superName, interfaces);
        this.type = name;
    }

    @Override
    public void visitSource(String source, String debug) {
        super.visitSource(source, debug);
        this.source = source;
    }

    // The method is buffered first: blocks are counted on the code as javac wrote it, and the token of
    // the invocation gets the slot after the method's own locals
    @Override
    public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        String self = label(type, name, descriptor, (access & Opcodes.ACC_STATIC) != 0);
        MethodVisitor next = super.visitMethod(access, name, descriptor, signature, exceptions);
        return new MethodNode(Opcodes.ASM9, access, name, descriptor, signature, exceptions) {
            @Override
            public void visitEnd() {
                int token = maxLocals;
                int first = Arrays.stream(instructions.toArray()).filter(LineNumberNode.class::isInstance)
                        .map(insn -> ((LineNumberNode) insn).line).findFirst().orElse(0);
                if (executed) {
                    blocks(instructions, token);
                }
                accept(calls(next, self, first, token));
            }
        };
    }

    // Before each label and each instruction that can leave the block, Simulator.__ran(token, n) reports
    // the n instructions since the last report. A call ends a block, as it can throw.
    private static void blocks(InsnList code, int token) {
        int n = 0;
        for (AbstractInsnNode insn : code.toArray()) {
            int opcode = insn.getOpcode();
            if (opcode >= 0) {
                n++;
            }
            boolean leaves = insn instanceof JumpInsnNode || insn instanceof TableSwitchInsnNode || insn instanceof LookupSwitchInsnNode
                    || insn instanceof MethodInsnNode || insn instanceof InvokeDynamicInsnNode
                    || opcode == Opcodes.ATHROW || (opcode >= Opcodes.IRETURN && opcode <= Opcodes.RETURN);
            if (n > 0 && (leaves || insn instanceof LabelNode)) {
                var ran = new InsnList();
                ran.add(new VarInsnNode(Opcodes.ILOAD, token));
                ran.add(new LdcInsnNode(n));
                ran.add(new MethodInsnNode(Opcodes.INVOKESTATIC, BytecodeUtils.SIMULATOR, "__ran", "(II)V", false));
                code.insertBefore(insn, ran);
                n = 0;
            }
        }
    }

    private MethodVisitor calls(MethodVisitor next, String self, int first, int token) {
        return new MethodVisitor(Opcodes.ASM9, next) {
            private int line = first;
            // NEW instructions not yet matched by their <init>; an <init> without one is super(...) or this(...)
            private int pending;

            @Override
            public void visitCode() {
                super.visitCode();
                hook(mv, "__enter", line, self, "I");
                if (executed) {
                    mv.visitVarInsn(Opcodes.ISTORE, token);
                } else {
                    mv.visitInsn(Opcodes.POP);
                }
            }

            @Override
            public void visitLineNumber(int line, Label start) {
                super.visitLineNumber(line, start);
                this.line = line;
            }

            @Override
            public void visitTypeInsn(int opcode, String type) {
                super.visitTypeInsn(opcode, type);
                if (opcode == Opcodes.NEW) {
                    pending++;
                }
            }

            // A call into the JavaCard API is recorded as a call; one within the applet as a call site,
            // as the callee records its own entry
            @Override
            public void visitMethodInsn(int opcode, String owner, String method, String desc, boolean isInterface) {
                boolean creates = method.equals("<init>") && pending > 0;
                if (creates) {
                    pending--;
                }
                // The __ran calls that blocks() inserted pass through here too
                if (!owner.equals(BytecodeUtils.SIMULATOR) &&(!method.equals("<init>") || creates)) {
                    boolean isstatic = opcode == Opcodes.INVOKESTATIC;
                    String callee = callee(owner, method, desc, isstatic);
                    if (callee != null) {
                        hook(mv, "__call", line, callee, "V");
                    } else {
                        hook(mv, "__site", line, label(owner, method, desc, isstatic), "V");
                    }
                }
                super.visitMethodInsn(opcode, owner, method, desc, isInterface);
            }
        };
    }

    // A Simulator hook with the source file, the line and the label; null and 0 for a class without debug info
    private void hook(MethodVisitor mv, String name, int line, String label, String returns) {
        if (source == null) {
            mv.visitInsn(Opcodes.ACONST_NULL);
        } else {
            mv.visitLdcInsn(source);
        }
        mv.visitLdcInsn(line);
        mv.visitLdcInsn(label);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, BytecodeUtils.SIMULATOR, name, "(Ljava/lang/String;ILjava/lang/String;)" + returns, false);
    }

    private String callee(String owner, String method, String desc, boolean isstatic) {
        String declaring = owner;
        while (loader.isolates(declaring)) {
            ClassReader reader = BytecodeUtils.reader(loader, declaring);
            if (declares(reader, method, desc) || inherits(reader, method, desc)) {
                return null;
            }
            if ((reader.getAccess() & Opcodes.ACC_INTERFACE) != 0) {
                break;
            }
            declaring = reader.getSuperName();
        }
        return label(declaring, method, desc, isstatic);
    }

    private boolean inherits(ClassReader reader, String method, String desc) {
        for (String iface : reader.getInterfaces()) {
            if (loader.isolates(iface)) {
                ClassReader parent = BytecodeUtils.reader(loader, iface);
                if (declares(parent, method, desc) || inherits(parent, method, desc)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean declares(ClassReader reader, String method, String desc) {
        var found = new boolean[1];
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
                found[0] |= name.equals(method) && descriptor.equals(desc);
                return null;
            }
        }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return found[0];
    }

    private static String label(String owner, String method, String desc, boolean isstatic) {
        String args = Arrays.stream(Type.getArgumentTypes(desc)).map(t -> simple(t.getClassName())).collect(Collectors.joining(","));
        String type = simple(Type.getObjectType(owner).getClassName());
        String name = method.equals("<init>") ? "new " + type : type + (isstatic ? "." : "#") + method;
        return name + "(" + args + ")";
    }

    private static String simple(String className) {
        return className.substring(className.lastIndexOf('.') + 1);
    }
}
