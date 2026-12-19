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
package com.zimbra.cs.service.mail;

import java.net.InetAddress;

import org.junit.Assert;
import org.junit.Test;

import com.zimbra.common.service.ServiceException;

/** CVE-2026-93632: veri kaynagi ic/yerel adreslere baglanamaz. */
public class TestDataSourceHostCheckTest {

    private static boolean internal(String literal) throws Exception {
        return TestDataSource.isInternalAddress(InetAddress.getByName(literal));
    }

    @Test
    public void internalRanges() throws Exception {
        for (String a : new String[] {"127.0.0.1", "0.0.0.0", "169.254.169.254", "10.1.2.3", "172.16.0.1",
                "192.168.1.1", "100.64.0.1", "100.127.255.254", "198.18.0.1", "240.0.0.1", "224.0.0.1", "::1", "::",
                "fe80::1", "fd00::1", "fc00::1", "::ffff:127.0.0.1", "::ffff:a9fe:a9fe", "::127.0.0.1",
                "64:ff9b::7f00:1"}) {
            Assert.assertTrue(a, internal(a));
        }
    }

    @Test
    public void publicRanges() throws Exception {
        for (String a : new String[] {"8.8.8.8", "100.128.0.1", "2001:4860:4860::8888", "64:ff9b::808:808"}) {
            Assert.assertFalse(a, internal(a));
        }
    }

    @Test(expected = ServiceException.class)
    public void unresolvableRefused() throws Exception {
        TestDataSource.checkHost("no-such-host.invalid");
    }

    @Test(expected = ServiceException.class)
    public void loopbackRefused() throws Exception {
        TestDataSource.checkHost("127.0.0.1");
    }
}
