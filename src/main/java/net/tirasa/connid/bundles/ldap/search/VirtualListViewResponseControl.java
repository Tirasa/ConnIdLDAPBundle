/*
 * ====================
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS HEADER.
 *
 * Copyright 2008-2009 Sun Microsystems, Inc. All rights reserved.
 *
 * The contents of this file are subject to the terms of the Common Development
 * and Distribution License("CDDL") (the "License").  You may not use this file
 * except in compliance with the License.
 *
 * You can obtain a copy of the License at
 * http://opensource.org/licenses/cddl1.php
 * See the License for the specific language governing permissions and limitations
 * under the License.
 *
 * When distributing the Covered Code, include this CDDL Header Notice in each file
 * and include the License file at http://opensource.org/licenses/cddl1.php.
 * If applicable, add the following below this CDDL Header, with the fields
 * enclosed by brackets [] replaced by your own identifying information:
 * "Portions Copyrighted [year] [name of copyright owner]"
 * ====================
 * Portions Copyrighted 2011 ConnId.
 */
package net.tirasa.connid.bundles.ldap.search;

import java.io.IOException;
import javax.naming.NamingException;

/**
 * Decoder for the LDAP Virtual List View response control (RFC 2891).
 */
public final class VirtualListViewResponseControl {

    public static final String OID = "2.16.840.1.113730.3.4.10";

    private final int targetOffset;

    private final int listSize;

    private final int resultCode;

    private final byte[] cookie;

    private VirtualListViewResponseControl(final int targetOffset, final int listSize, final int resultCode,
            final byte[] cookie) {

        this.targetOffset = targetOffset;
        this.listSize = listSize;
        this.resultCode = resultCode;
        this.cookie = cookie;
    }

    public static VirtualListViewResponseControl decode(final byte[] value) throws IOException {
        int targetOffset = 0;
        int listSize = 0;
        int resultCode = 0;
        byte[] cookie = null;

        if (value != null && value.length > 0) {
            BerReader reader = new BerReader(value);
            int sequenceTag = reader.readTag();
            if (sequenceTag != 0x30) {
                throw new IOException("Expected SEQUENCE tag, found " + sequenceTag);
            }
            reader.readLength();

            targetOffset = reader.readInt(0x02);
            listSize = reader.readInt(0x02);
            resultCode = reader.readInt(0x0A);

            if (reader.bytesLeft() > 0 && reader.peekTag() == 0x04) {
                cookie = reader.readOctetString();
            }
        }

        return new VirtualListViewResponseControl(targetOffset, listSize, resultCode, cookie);
    }

    public byte[] getContextID() {
        return cookie;
    }

    public NamingException getException() {
        NamingException exception = new NamingException("Virtual List View operation failed with result code "
                + resultCode);
        exception.setResolvedObj(resultCode);
        return exception;
    }

    public int getListSize() {
        return listSize;
    }

    public int getResultCode() {
        return resultCode;
    }

    public int getTargetOffset() {
        return targetOffset;
    }

    private static final class BerReader {

        private final byte[] buffer;

        private int position;

        private BerReader(final byte[] buffer) {
            this.buffer = buffer;
        }

        private int bytesLeft() {
            return buffer.length - position;
        }

        private int peekTag() {
            return buffer[position] & 0xFF;
        }

        private int readTag() throws IOException {
            if (bytesLeft() <= 0) {
                throw new IOException("Unexpected end of BER data");
            }
            return buffer[position++] & 0xFF;
        }

        private int readLength() throws IOException {
            int length = readByte();
            if ((length & 0x80) != 0) {
                int numberOfBytes = length & 0x7F;
                if (numberOfBytes == 0 || numberOfBytes > 4) {
                    throw new IOException("Unsupported BER length");
                }
                length = 0;
                for (int i = 0; i < numberOfBytes; i++) {
                    length = (length << 8) | readByte();
                }
            }
            if (length < 0 || length > bytesLeft()) {
                throw new IOException("Invalid BER length");
            }
            return length;
        }

        private int readInt(final int expectedTag) throws IOException {
            int tag = readTag();
            if (tag != expectedTag) {
                throw new IOException("Expected tag " + expectedTag + ", found " + tag);
            }
            int length = readLength();
            if (length == 0 || length > 4) {
                throw new IOException("Unsupported BER integer length");
            }
            int value = (buffer[position] & 0x80) == 0 ? 0 : -1;
            for (int i = 0; i < length; i++) {
                value = (value << 8) | (buffer[position++] & 0xFF);
            }
            return value;
        }

        private byte[] readOctetString() throws IOException {
            int tag = readTag();
            if (tag != 0x04) {
                throw new IOException("Expected tag 4, found " + tag);
            }
            int length = readLength();
            byte[] result = new byte[length];
            System.arraycopy(buffer, position, result, 0, length);
            position += length;
            return result;
        }

        private int readByte() throws IOException {
            if (bytesLeft() <= 0) {
                throw new IOException("Unexpected end of BER data");
            }
            return buffer[position++] & 0xFF;
        }
    }
}
