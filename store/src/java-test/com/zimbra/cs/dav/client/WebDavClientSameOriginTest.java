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
package com.zimbra.cs.dav.client;

import org.junit.Assert;
import org.junit.Test;

/** CVE-2026-93632: CalDAV istemcisi yalniz veri kaynagi kokenine istek acar. */
public class WebDavClientSameOriginTest {
    private static final String BASE = "https://dav.example.com";

    @Test
    public void allowed() {
        Assert.assertTrue(WebDavClient.isSameOrigin(BASE, "/principals/u/"));
        Assert.assertTrue(WebDavClient.isSameOrigin(BASE, "https://dav.example.com/x"));
        Assert.assertTrue(WebDavClient.isSameOrigin(BASE, "https://DAV.example.com:443/x"));
    }

    @Test
    public void refused() {
        Assert.assertFalse(WebDavClient.isSameOrigin(BASE, "//evil.com/x"));
        Assert.assertFalse(WebDavClient.isSameOrigin(BASE, "@evil.com/x"));
        Assert.assertFalse(WebDavClient.isSameOrigin(BASE, ".evil.com/x"));
        Assert.assertFalse(WebDavClient.isSameOrigin(BASE, "x"));
        Assert.assertFalse(WebDavClient.isSameOrigin(BASE, "/\\\\evil.com/x"));
        Assert.assertFalse(WebDavClient.isSameOrigin(BASE, "http://127.0.0.1:8080/service/soap/"));
        Assert.assertFalse(WebDavClient.isSameOrigin(BASE, "https://dav.example.com@evil.com/"));
        Assert.assertFalse(WebDavClient.isSameOrigin(BASE, "http://dav.example.com/x"));
        Assert.assertFalse(WebDavClient.isSameOrigin(BASE, "https://dav.example.com:8443/x"));
        Assert.assertFalse(WebDavClient.sameOrigin(BASE, BASE + "@evil.com/x"));
    }
}
