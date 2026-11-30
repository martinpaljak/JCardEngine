// SPDX-FileCopyrightText: 2026 Martin Paljak <martin@martinpaljak.net>
// SPDX-FileCopyrightText: 2011 Licel LLC.
// SPDX-License-Identifier: Apache-2.0
package com.licel.jcardsim.crypto;

import javacard.security.CryptoException;
import javacard.security.ECKey;
import javacard.security.Key;
import javacard.security.KeyBuilder;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.math.ec.ECCurve;

import java.math.BigInteger;
import java.util.Set;

// EC domain parameters, held by one key or shared by reference between the keys built with
// buildKeyWithSharedDomain. On its own it is the parameters object of KeyBuilder.ALG_TYPE_EC_*_PARAMETERS:
// an ECKey and Key without a key value. Reads rebuild the BouncyCastle parameters every call, so a change
// through one holder is seen by every key pointing at it.
public final class ECDomain implements ECKey, Key {
    // XXX: KeyBuilder.TYPE_EC_FP_PARAMETERS and TYPE_EC_F2M_PARAMETERS of Java Card 3.1; 3.0.5 defines no type for a parameters object
    public static final byte TYPE_EC_FP_PARAMETERS = 0x29;
    public static final byte TYPE_EC_F2M_PARAMETERS = 0x28;

    private static final Set<Integer> F2M_SIZES = Set.of(113, 131, 163, 193, 233, 283, 409, 571);
    private static final Set<Integer> FP_SIZES = Set.of(112, 128, 160, 192, 224, 256, 384, 521);

    private final short size;
    private final boolean prime;
    private final byte memoryType;
    private final ByteContainer a;
    private final ByteContainer b;
    private final ByteContainer g;
    private final ByteContainer r;
    private final ByteContainer fp;
    private short k;
    private short e1;
    private short e2;
    private short e3;
    private boolean isKInitialized;

    // keyType is a public or private key type of the field kind
    public ECDomain(byte keyType, short keySize, byte memoryType) {
        if (keySize <= 0) {
            CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
        }
        this.size = keySize;
        this.prime = keyType == KeyBuilder.TYPE_EC_FP_PUBLIC || keyType == KeyBuilder.TYPE_EC_FP_PRIVATE;
        this.memoryType = memoryType;

        // field elements occupy the field byte length; a curve's order is at most one byte wider
        // than the field, so r is sized to that bound and holds the order at whatever width is set.
        var fieldBytes = (keySize + 7) / 8;
        a = new ByteContainer(memoryType, fieldBytes);
        b = new ByteContainer(memoryType, fieldBytes);
        g = new ByteContainer(memoryType, 1 + 2 * fieldBytes);
        r = new ByteContainer(memoryType, orderBytes(keySize), true);
        fp = new ByteContainer(memoryType, fieldBytes);

        var defaults = getOptionalDomainParameters(keyType, keySize);
        if (defaults != null) {
            setDomainParameters(defaults);
        }
    }

    // a curve's order is at most one byte wider than its field, so this width holds the order of
    // any curve at this field size, named or applet-defined.
    static short orderBytes(short keySize) {
        return (short) ((keySize + 7) / 8 + 1);
    }

    @Override
    public short getSize() {
        return size;
    }

    @Override
    public byte getType() {
        return prime ? TYPE_EC_FP_PARAMETERS : TYPE_EC_F2M_PARAMETERS;
    }

    public byte getMemoryType() {
        return memoryType;
    }

    // KeyBuilder.buildKeyWithSharedDomain: a key of this field kind that shares this object
    public Key buildKey(byte algorithmicKeyType, byte keyMemoryType) {
        if (prime != (algorithmicKeyType == KeyBuilder.ALG_TYPE_EC_FP_PRIVATE || algorithmicKeyType == KeyBuilder.ALG_TYPE_EC_FP_PUBLIC)) {
            CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
        }
        switch (algorithmicKeyType) {
            case KeyBuilder.ALG_TYPE_EC_FP_PRIVATE, KeyBuilder.ALG_TYPE_EC_F2M_PRIVATE:
                return new ECPrivateKeyImpl(prime ? KeyBuilder.TYPE_EC_FP_PRIVATE : KeyBuilder.TYPE_EC_F2M_PRIVATE, size, keyMemoryType, this);
            case KeyBuilder.ALG_TYPE_EC_FP_PUBLIC, KeyBuilder.ALG_TYPE_EC_F2M_PUBLIC:
                return new ECPublicKeyImpl(prime ? KeyBuilder.TYPE_EC_FP_PUBLIC : KeyBuilder.TYPE_EC_F2M_PUBLIC, size, keyMemoryType, this);
            default:
                break;
        }
        CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
        return null;
    }

    @Override
    public void clearKey() {
        a.clear();
        b.clear();
        g.clear();
        r.clear();
        fp.clear();
        k = 0;
        e1 = 0;
        e2 = 0;
        e3 = 0;
        isKInitialized = false;
    }

    @Override
    public boolean isInitialized() {
        // the cofactor is not needed: ECKey.setK, "need not be specified for the key to be initialized"
        return a.isInitialized() && b.isInitialized() && g.isInitialized() && r.isInitialized()
                && (fp.isInitialized() || e1 != 0);
    }

    @Override
    public void setFieldFP(byte[] buffer, short offset, short length) throws CryptoException {
        fp.setBytes(buffer, offset, length);
    }

    @Override
    public void setFieldF2M(short e) throws CryptoException {
        setFieldF2M(e, (short) 0, (short) 0);
    }

    @Override
    public void setFieldF2M(short e1, short e2, short e3) throws CryptoException {
        this.e1 = e1;
        this.e2 = e2;
        this.e3 = e3;
    }

    @Override
    public void setA(byte[] buffer, short offset, short length) throws CryptoException {
        a.setBytes(buffer, offset, length);
    }

    @Override
    public void setB(byte[] buffer, short offset, short length) throws CryptoException {
        b.setBytes(buffer, offset, length);
    }

    @Override
    public void setG(byte[] buffer, short offset, short length) throws CryptoException {
        g.setExact(buffer, offset, length);
    }

    @Override
    public void setR(byte[] buffer, short offset, short length) throws CryptoException {
        r.setBytes(buffer, offset, length);
    }

    @Override
    public void setK(short k) {
        this.k = k;
        isKInitialized = true;
    }

    @Override
    public short getField(byte[] buffer, short offset) throws CryptoException {
        return fp.getBytes(buffer, offset);
    }

    @Override
    public short getA(byte[] buffer, short offset) throws CryptoException {
        return a.getBytes(buffer, offset);
    }

    @Override
    public short getB(byte[] buffer, short offset) throws CryptoException {
        return b.getBytes(buffer, offset);
    }

    @Override
    public short getG(byte[] buffer, short offset) throws CryptoException {
        return g.getBytes(buffer, offset);
    }

    @Override
    public short getR(byte[] buffer, short offset) throws CryptoException {
        return r.getBytes(buffer, offset);
    }

    @Override
    public short getK() throws CryptoException {
        if (!isKInitialized) {
            CryptoException.throwIt(CryptoException.UNINITIALIZED_KEY);
        }
        return k;
    }

    ECDomainParameters getDomainParameters() {
        if (!isInitialized()) {
            CryptoException.throwIt(CryptoException.UNINITIALIZED_KEY);
        }
        // a cofactor that was never set counts as 1
        var h = BigInteger.valueOf(isKInitialized ? k : 1);
        ECCurve curve;
        if (fp.isInitialized()) {
            curve = new ECCurve.Fp(fp.getBigInteger(), a.getBigInteger(), b.getBigInteger(), r.getBigInteger(), h);
        } else {
            curve = new ECCurve.F2m(size, e1, e2, e3, a.getBigInteger(), b.getBigInteger(), r.getBigInteger(), h);
        }
        return new ECDomainParameters(curve, curve.decodePoint(g.getBytes()), r.getBigInteger(), h);
    }

    private void setDomainParameters(ECDomainParameters parameters) {
        a.setBigInteger(parameters.getCurve().getA().toBigInteger());
        b.setBigInteger(parameters.getCurve().getB().toBigInteger());
        // generator: 04 || X || Y, coordinates already padded to the field length by BouncyCastle
        g.setBytes(parameters.getG().getEncoded(false));
        // order
        r.setBigInteger(parameters.getN());
        // cofactor
        setK(parameters.getH().shortValue());
        if (parameters.getCurve() instanceof ECCurve.Fp ecfp) {
            fp.setBigInteger(ecfp.getQ());
        } else {
            ECCurve.F2m ecf2m = (ECCurve.F2m) parameters.getCurve();
            setFieldF2M((short) ecf2m.getK1(), (short) ecf2m.getK2(), (short) ecf2m.getK3());
        }
    }

    @Override
    public void copyDomainParametersFrom(ECKey key) throws CryptoException {
        // ECKey has no getter for the F2M field, so the source must be one of ours
        ECDomain src = key instanceof ECDomain domain ? domain : key instanceof ECKeyImpl impl ? impl.domain : null;
        if (src == null) {
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            return;
        }
        if (!src.isInitialized()) {
            CryptoException.throwIt(CryptoException.UNINITIALIZED_KEY);
        }
        if (src.fp.isInitialized()) {
            fp.setBytes(src.fp.getBytes());
        } else {
            setFieldF2M(src.e1, src.e2, src.e3);
        }
        a.setBytes(src.a.getBytes());
        b.setBytes(src.b.getBytes());
        g.setBytes(src.g.getBytes());
        r.setBytes(src.r.getBytes());
        if (src.isKInitialized) {
            setK(src.k);
        }
    }

    static ECDomainParameters getDefaultsDomainParameters(byte keyType, short keySize) {
        var defaults = getOptionalDomainParameters(keyType, keySize);
        if (defaults == null) {
            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
        }
        return defaults;
    }

    static ECDomainParameters getOptionalDomainParameters(byte keyType, short keySize) {
        // Curve names follow SECG SEC 2 (http://www.secg.org/sec2-v2.pdf).
        String curveName;
        if (F2M_SIZES.contains((int) keySize)) {
            if (keyType != KeyBuilder.TYPE_EC_F2M_PRIVATE && keyType != KeyBuilder.TYPE_EC_F2M_PUBLIC) {
                CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            }
            curveName = "sect" + keySize + "r1";
        } else if (FP_SIZES.contains((int) keySize)) {
            if (keyType != KeyBuilder.TYPE_EC_FP_PRIVATE && keyType != KeyBuilder.TYPE_EC_FP_PUBLIC) {
                CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
            }
            curveName = "secp" + keySize + "r1";
        } else {
            return null;
        }
        var x9params = SECNamedCurves.getByName(curveName);
        if (x9params == null) {
            return null;
        }
        return new ECDomainParameters(x9params.getCurve(), x9params.getG(), x9params.getN(), x9params.getH(), x9params.getSeed());
    }
}
