/*
 * ***** BEGIN LICENSE BLOCK *****
 * Zimbra Collaboration Suite Server
 * Copyright (C) 2026 Synacor, Inc.
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free Software Foundation,
 * version 2 of the License.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
 * without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 * See the GNU General Public License for more details.
 * You should have received a copy of the GNU General Public License along with this program.
 * If not, see <https://www.gnu.org/licenses/>.
 * ***** END LICENSE BLOCK *****
 */
package com.zimbra.cs.html;

import java.io.ByteArrayOutputStream;
import java.net.IDN;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Same-host check for FORM action URLs (DefangFilter and OWASP ActionAttributePolicy).
 *
 * CVE-2026-93630: the host must be compared the way the browser will resolve it,
 * not as java.net.URL reports the raw text. The action host is canonicalized
 * (tab/newline removal, backslash as slash, userinfo and port removal,
 * percent-decoding, IDN/fullwidth mapping, lower case, trailing dot) before the
 * comparison. Anything that cannot be canonicalized safely, relative URLs and
 * "http:host" forms without "//" are treated as same-origin and blocked.
 */
public final class FormActionHostCheck {

    public static final String BLOCKED = "SAMEHOSTFORMPOST-BLOCKED";

    private static final Pattern SCHEME = Pattern.compile("^([a-zA-Z][a-zA-Z0-9+.\\-]*):");
    private static final String FORBIDDEN_HOST_CHARS = "#%/:<>?@[\\]^|";

    private FormActionHostCheck() {
    }

    /**
     * @return true if a form with this action would post to reqHost, or if that cannot be ruled out
     */
    public static boolean isSameHostOrUnsafe(String action, String reqHost) {
        if (action == null || reqHost == null) {
            return false;
        }
        String url = stripUrlNoise(action);
        Matcher m = SCHEME.matcher(url);
        if (!m.find()) {
            // relative URL, resolves against the Zimbra origin
            return true;
        }
        String scheme = m.group(1).toLowerCase(Locale.ENGLISH);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            // non-web schemes: unchanged legacy behaviour
            try {
                String host = new URL(url).getHost();
                return host != null && host.equalsIgnoreCase(reqHost);
            } catch (MalformedURLException e) {
                return true;
            }
        }
        String rest = url.substring(m.end()).replace('\\', '/');
        int slashes = 0;
        while (slashes < rest.length() && rest.charAt(slashes) == '/') {
            slashes++;
        }
        if (slashes < 2) {
            // "http:host/x" may be resolved as a path relative to the Zimbra origin
            return true;
        }
        rest = rest.substring(slashes);
        int end = rest.length();
        for (char c : new char[] {'/', '?', '#'}) {
            int idx = rest.indexOf(c);
            if (idx >= 0 && idx < end) {
                end = idx;
            }
        }
        String authority = rest.substring(0, end);
        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            authority = authority.substring(at + 1);
        }
        String host;
        if (authority.startsWith("[")) {
            int close = authority.indexOf(']');
            if (close < 0) {
                return true;
            }
            host = authority.substring(0, close + 1).toLowerCase(Locale.ENGLISH);
        } else {
            int colon = authority.indexOf(':');
            if (colon >= 0) {
                authority = authority.substring(0, colon);
            }
            host = canonicalHost(authority, true);
        }
        if (host == null || host.isEmpty()) {
            return true;
        }
        String req = canonicalHost(reqHost, false);
        if (req == null) {
            req = reqHost.toLowerCase(Locale.ENGLISH);
        }
        return sameHost(host, req);
    }

    /**
     * Tarayici ayni IP'yi farkli yazimlarla (0x0a000005, 012.0.0.5, 10.5, 167772165, [::ffff:a00:5]) kabul eder;
     * IP literal'leri deger olarak karsilastirilir. Istek hostu IP iken cozulemeyen sayisal action hostu engellenir.
     */
    static boolean sameHost(String host, String req) {
        long hv = ipv4Value(host);
        long rv = ipv4Value(req);
        if (hv >= 0 && rv >= 0) {
            return hv == rv;
        }
        if ((rv >= 0 || isIpv6Literal(req)) && endsInNumber(host)) {
            return true;
        }
        if (isIpv6Literal(host) || isIpv6Literal(req)) {
            byte[] a = ipBytes(host);
            byte[] b = ipBytes(req);
            if (a != null && b != null) {
                return java.util.Arrays.equals(a, b);
            }
            // biri IPv6 literal, digeri IPv4: IPv4-mapped karsilastirma
            if (a != null && rv >= 0) {
                return java.util.Arrays.equals(a, ipBytes("::ffff:" + ipv4String(rv)));
            }
            if (b != null && hv >= 0) {
                return java.util.Arrays.equals(b, ipBytes("::ffff:" + ipv4String(hv)));
            }
            return a == null && isIpv6Literal(host);
        }
        return host.equals(req);
    }

    private static boolean isIpv6Literal(String h) {
        return h != null && h.indexOf(':') >= 0;
    }

    private static byte[] ipBytes(String h) {
        if (!isIpv6Literal(h)) {
            return null;
        }
        String v = h.startsWith("[") && h.endsWith("]") ? h.substring(1, h.length() - 1) : h;
        if (!v.matches("[0-9a-fA-F:.]+")) {
            return null;
        }
        try {
            byte[] b = java.net.InetAddress.getByName(v).getAddress();
            if (b.length == 4) {
                byte[] m = new byte[16];
                m[10] = (byte) 0xff;
                m[11] = (byte) 0xff;
                System.arraycopy(b, 0, m, 12, 4);
                return m;
            }
            return b;
        } catch (java.net.UnknownHostException e) {
            return null;
        }
    }

    private static String ipv4String(long v) {
        return ((v >> 24) & 255) + "." + ((v >> 16) & 255) + "." + ((v >> 8) & 255) + "." + (v & 255);
    }

    /** WHATWG "ends in a number": son etiket sayisal ise tarayici hostu IPv4 olarak ayristirir. */
    static boolean endsInNumber(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String last = host.substring(host.lastIndexOf('.') + 1);
        return last.matches("[0-9]+") || last.matches("0[xX][0-9a-fA-F]*");
    }

    /** WHATWG IPv4 ayristiricisi: 1-4 parca, onaltilik (0x) / sekizlik (0) / onluk; IPv4 degilse -1. */
    static long ipv4Value(String host) {
        if (host == null || host.isEmpty() || !endsInNumber(host)) {
            return -1;
        }
        String[] parts = host.split("\\.", -1);
        if (parts.length > 4) {
            return -1;
        }
        long[] nums = new long[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i];
            if (p.isEmpty()) {
                return -1;
            }
            int radix = 10;
            if (p.length() >= 2 && (p.startsWith("0x") || p.startsWith("0X"))) {
                p = p.substring(2);
                radix = 16;
            } else if (p.length() >= 2 && p.charAt(0) == '0') {
                p = p.substring(1);
                radix = 8;
            }
            if (p.isEmpty()) {
                nums[i] = 0;
                continue;
            }
            if (p.length() > 12) {
                return -1;
            }
            try {
                nums[i] = Long.parseLong(p, radix);
            } catch (NumberFormatException e) {
                return -1;
            }
        }
        for (int i = 0; i < nums.length - 1; i++) {
            if (nums[i] > 255) {
                return -1;
            }
        }
        long last = nums[nums.length - 1];
        if (last >= (1L << (8 * (5 - nums.length)))) {
            return -1;
        }
        long v = last;
        for (int i = 0; i < nums.length - 1; i++) {
            v += nums[i] << (8 * (3 - i));
        }
        return v;
    }

    static String stripUrlNoise(String value) {
        int start = 0;
        int end = value.length();
        while (start < end && value.charAt(start) <= 0x20) {
            start++;
        }
        while (end > start && value.charAt(end - 1) <= 0x20) {
            end--;
        }
        StringBuilder sb = new StringBuilder(end - start);
        for (int i = start; i < end; i++) {
            char c = value.charAt(i);
            if (c != '\t' && c != '\n' && c != '\r') {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * @return canonical ASCII host name, or null if it cannot be canonicalized safely
     */
    static String canonicalHost(String host, boolean percentDecode) {
        String h = host;
        if (percentDecode) {
            h = percentDecode(h);
            if (h == null) {
                return null;
            }
        }
        try {
            h = IDN.toASCII(h, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            return null;
        }
        h = h.toLowerCase(Locale.ENGLISH);
        while (h.endsWith(".")) {
            h = h.substring(0, h.length() - 1);
        }
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            if (c <= 0x20 || c >= 0x7f || FORBIDDEN_HOST_CHARS.indexOf(c) >= 0) {
                return null;
            }
        }
        return h;
    }

    static String percentDecode(String value) {
        if (value.indexOf('%') < 0) {
            return value;
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        StringBuilder sb = new StringBuilder();
        int i = 0;
        while (i < value.length()) {
            char c = value.charAt(i);
            if (c == '%') {
                if (i + 2 >= value.length()) {
                    return null;
                }
                int hi = Character.digit(value.charAt(i + 1), 16);
                int lo = Character.digit(value.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) {
                    return null;
                }
                bytes.write((hi << 4) + lo);
                i += 3;
            } else {
                if (bytes.size() > 0) {
                    String decoded = decodeUtf8(bytes.toByteArray());
                    if (decoded == null) {
                        return null;
                    }
                    sb.append(decoded);
                    bytes.reset();
                }
                sb.append(c);
                i++;
            }
        }
        if (bytes.size() > 0) {
            String decoded = decodeUtf8(bytes.toByteArray());
            if (decoded == null) {
                return null;
            }
            sb.append(decoded);
        }
        return sb.toString();
    }

    private static String decodeUtf8(byte[] data) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(data)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }
}
