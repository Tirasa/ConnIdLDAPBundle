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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import javax.naming.ldap.BasicControl;

/**
 * The LDAP Virtual List View request control (RFC 2891).
 */
public final class VirtualListViewControl extends BasicControl {

    private static final long serialVersionUID = 7739016048653396131L;

    public static final String OID = "2.16.840.1.113730.3.4.9";

    private final int beforeCount;

    private final int afterCount;

    private final int targetOffset;

    private final int listSize;

    private byte[] cookie;

    public VirtualListViewControl(
            final int targetOffset,
            final int listSize,
            final int beforeCount,
            final int afterCount,
            final boolean criticality) throws IOException {

        super(OID, criticality, null);

        if (targetOffset < 0 || listSize < 0 || beforeCount < 0 || afterCount < 0) {
            throw new IllegalArgumentException();
        }

        this.targetOffset = targetOffset;
        this.listSize = listSize;
        this.beforeCount = beforeCount;
        this.afterCount = afterCount;
        this.value = encodeValue();
    }

    public void setContextID(final byte[] cookie) throws IOException {
        if (this.cookie != cookie) {
            this.cookie = cookie;
            this.value = encodeValue();
        } else {
            this.cookie = cookie;
        }
    }

    private byte[] encodeValue() throws IOException {
        ByteArrayOutputStream sequenceContent = new ByteArrayOutputStream();
        sequenceContent.write(encodeInteger(beforeCount));
        sequenceContent.write(encodeInteger(afterCount));

        ByteArrayOutputStream targetContent = new ByteArrayOutputStream();
        targetContent.write(encodeInteger(targetOffset));
        targetContent.write(encodeInteger(listSize));
        sequenceContent.write(encodeTlv(0xA0, targetContent.toByteArray()));

        if (cookie != null) {
            sequenceContent.write(encodeTlv(0x04, cookie));
        }

        return encodeTlv(0x30, sequenceContent.toByteArray());
    }

    private static byte[] encodeInteger(final int value) throws IOException {
        byte[] bytes = {
            (byte) (value >> 24),
            (byte) (value >> 16),
            (byte) (value >> 8),
            (byte) value
        };
        int start = 0;
        while (start < bytes.length - 1
                && ((bytes[start] == 0 && (bytes[start + 1] & 0x80) == 0)
                || (bytes[start] == -1 && (bytes[start + 1] & 0x80) != 0))) {
            start++;
        }

        byte[] content = new byte[bytes.length - start];
        System.arraycopy(bytes, start, content, 0, content.length);
        return encodeTlv(0x02, content);
    }

    private static byte[] encodeTlv(final int tag, final byte[] content) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        if (content.length < 0x80) {
            out.write(content.length);
        } else {
            byte[] lengthBytes = {
                (byte) (content.length >> 24),
                (byte) (content.length >> 16),
                (byte) (content.length >> 8),
                (byte) content.length
            };
            int start = 0;
            while (start < lengthBytes.length - 1 && lengthBytes[start] == 0) {
                start++;
            }
            out.write(0x80 | (lengthBytes.length - start));
            out.write(lengthBytes, start, lengthBytes.length - start);
        }
        out.write(content);
        return out.toByteArray();
    }
}
