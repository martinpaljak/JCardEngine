// SPDX-FileCopyrightText: 2022 Licel Corporation.
// SPDX-License-Identifier: Apache-2.0
package com.licel.jcardsim.samples.client;

import com.licel.jcardsim.samples.GlobalArrayAccess;
import javacard.framework.*;
import org.globalplatform.GPSystem;

/**
 * Global array client applet.
 *
 * <p>Supported APDUs:</p>
 *
 * <ul>
 *     <li><code>CLA=0x10 INS=1</code> Read global byte array with size from <code>Le</code></li>
 *     <li><code>CLA=0x10 INS=2</code> Write global byte array value from <code>CData</code></li>
 * </ul>
 */
public class GlobalArrayClientApplet extends Applet {
    private static final byte CLA = 0x10;
    private static final byte INS_READ_GLOBAL_ARRAY_BYTE = 0x01;
    private static final byte INS_WRITE_GLOBAL_ARRAY_BYTE = 0x02;

    private static final short MAX_ALLOWED_GLOBAL_ARRAY_SIZE_BYTES = 64;

    private AID serverAppletAID;

    private byte[] dummy;
    /**
     * This method is called once during applet instantiation process.
     *
     * @param bArray  the array containing installation parameters
     * @param bOffset the starting offset in bArray
     * @param bLength the length in bytes of the parameter data in bArray
     * @throws ISOException if the install method failed
     */
    public static void install(byte[] bArray, short bOffset, byte bLength) throws ISOException {
        new GlobalArrayClientApplet(bArray, bOffset, bLength).register(bArray, (short) (bOffset + 1), bArray[bOffset]);
    }

    protected GlobalArrayClientApplet(byte[] bArray, short bOffset, byte bLength) {
        // Skip AID and privileges
        bOffset += (short) (1 + bArray[bOffset]);
        bOffset += (short) (1 + bArray[bOffset]);
        // Actual parameters
        byte aidLen = bArray[bOffset];
        serverAppletAID = new AID(bArray, (short) (bOffset + 1), aidLen);
        dummy = new byte[13];
    }


    @Override
    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }

        byte[] buffer = apdu.getBuffer();

        if (buffer[ISO7816.OFFSET_CLA] != CLA) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }

        switch (buffer[ISO7816.OFFSET_INS]) {
            case INS_READ_GLOBAL_ARRAY_BYTE:
                readGlobalArrayByte(apdu);
                return;

            case INS_WRITE_GLOBAL_ARRAY_BYTE:
                writeGlobalArrayByte(apdu);
                return;

            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private void readGlobalArrayByte(APDU apdu) {
        // This client provides no Shareable of its own, so requesting one from itself returns null.
        if (JCSystem.getAppletShareableInterfaceObject(JCSystem.getAID(), (byte) 0) != null) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        GlobalArrayAccess shared = (GlobalArrayAccess) JCSystem.getAppletShareableInterfaceObject(serverAppletAID, (byte) 0);
        byte[] globalArrayByte = (byte[]) shared.getGlobalArrayRef(GPSystem.getRegistryEntry(null));

        short le = apdu.setOutgoing();
        apdu.setOutgoingLength(le);
        apdu.sendBytesLong(globalArrayByte, (short) 0, le);
    }

    private void writeGlobalArrayByte(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        byte numBytes = buffer[ISO7816.OFFSET_LC];
        if ((numBytes > MAX_ALLOWED_GLOBAL_ARRAY_SIZE_BYTES) || (numBytes == 0)) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        GlobalArrayAccess shared = (GlobalArrayAccess) JCSystem.getAppletShareableInterfaceObject(serverAppletAID, (byte) 0);
        byte[] globalArrayByte = (byte[]) shared.getGlobalArrayRef(GPSystem.getRegistryEntry(null));

        byte bytesRead = (byte) apdu.setIncomingAndReceive();
        byte bufferOffset = 0;

        while (bytesRead > 0) {
            Util.arrayCopyNonAtomic(buffer, ISO7816.OFFSET_CDATA, globalArrayByte, bufferOffset, bytesRead);
            bufferOffset += bytesRead;
            bytesRead = (byte) apdu.receiveBytes(ISO7816.OFFSET_CDATA);
        }
    }

}
