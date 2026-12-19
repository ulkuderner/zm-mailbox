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

import org.junit.Assert;
import org.junit.Test;

public class FormActionHostCheckTest {

    private static final String HOST = "mail.zimbra.com";

    private static boolean blocked(String action) {
        return FormActionHostCheck.isSameHostOrUnsafe(action, HOST);
    }

    @Test
    public void legacyCases() {
        Assert.assertTrue(blocked("http://mail.zimbra.com:7070/service/soap/ModifyFilterRulesRequest"));
        Assert.assertTrue(blocked("http://mail.zimbra.com/service/soap/ModifyFilterRulesRequest"));
        Assert.assertTrue(blocked("/service/soap/ModifyFilterRulesRequest"));
        Assert.assertFalse(blocked("http://zimbra.vmware.com:7070/service/soap/ModifyFilterRulesRequest"));
        Assert.assertFalse(blocked("https://www.example.com/subscribe"));
        Assert.assertFalse(blocked("mailto:someone@example.com"));
    }

    // CVE-2026-93630: host spellings the browser canonicalizes to the Zimbra host
    @Test
    public void canonicalizedHostIsBlocked() {
        Assert.assertTrue(blocked("https://mail%2ezimbra.com/service/soap"));
        Assert.assertTrue(blocked("https://%6D%61%69%6C.zimbra.com/service/soap"));
        Assert.assertTrue(blocked("https://MAIL.ZIMBRA.COM/service/soap"));
        Assert.assertTrue(blocked("https://mail.zimbra.com./service/soap"));
        Assert.assertTrue(blocked("https://evil.com@mail.zimbra.com/service/soap"));
        Assert.assertTrue(blocked("https:\\\\mail.zimbra.com\\service\\soap"));
        Assert.assertTrue(blocked("https:/\\mail.zimbra.com/service/soap"));
        Assert.assertTrue(blocked("https://mail.zim\tbra.com/service/soap"));
        Assert.assertTrue(blocked(" https://mail.zimbra.com/service/soap"));
        Assert.assertTrue(blocked("https://\uff4d\uff41\uff49\uff4c.zimbra.com/service/soap"));
        Assert.assertTrue(blocked("https://mail\u3002zimbra.com/service/soap"));
        Assert.assertTrue(blocked("//mail.zimbra.com/service/soap"));
        Assert.assertTrue(blocked("https:mail.zimbra.com/service/soap"));
    }

    @Test
    public void undecodableHostIsBlocked() {
        Assert.assertTrue(blocked("https://mail%2/service/soap"));
        Assert.assertTrue(blocked("https://mail%zz.zimbra.com/service/soap"));
        Assert.assertTrue(blocked("https://mail%c3.zimbra.com/service/soap"));
        Assert.assertTrue(blocked("https://mail.zimbra.com%40evil.com/service/soap"));
    }

    // IP literal yazimlari (WHATWG IPv4: 1-4 parca, onaltilik/sekizlik) deger olarak karsilastirilir
    @Test
    public void numericHostSpellingsAreBlocked() {
        String ip = "10.0.0.5";
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://10.0.0.5/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://0x0a000005/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://0xA.0.0.5/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://012.0.0.5/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://10.5/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://10.0.5/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://167772165/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://10.0.0.5./service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://%31%30.0.0.5/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://[::ffff:10.0.0.5]/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://[::ffff:a00:5]/service/soap", ip));
        // cozulemeyen sayisal host, istek IP iken engellenir (fail-closed)
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://99999999999/service/soap", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://1.2.3.4.5/service/soap", ip));
        Assert.assertFalse(FormActionHostCheck.isSameHostOrUnsafe("https://10.0.0.6/service/soap", ip));
        Assert.assertFalse(FormActionHostCheck.isSameHostOrUnsafe("https://0x0a000006/service/soap", ip));
        Assert.assertFalse(FormActionHostCheck.isSameHostOrUnsafe("https://example.com/x", ip));
        Assert.assertTrue(FormActionHostCheck.isSameHostOrUnsafe("https://[0:0:0:0:0:0:0:1]/x", "[::1]"));
        Assert.assertFalse(FormActionHostCheck.isSameHostOrUnsafe("https://[::2]/x", "[::1]"));
    }

    @Test
    public void ipv4Parser() {
        Assert.assertEquals(0x0a000005L, FormActionHostCheck.ipv4Value("0x0a000005"));
        Assert.assertEquals(0x0a000005L, FormActionHostCheck.ipv4Value("012.0.0.5"));
        Assert.assertEquals(0x7f000001L, FormActionHostCheck.ipv4Value("127.1"));
        Assert.assertEquals(0L, FormActionHostCheck.ipv4Value("0"));
        Assert.assertEquals(-1L, FormActionHostCheck.ipv4Value("256.0.0.1"));
        Assert.assertEquals(-1L, FormActionHostCheck.ipv4Value("4294967296"));
        Assert.assertEquals(-1L, FormActionHostCheck.ipv4Value("08.0.0.1"));
        Assert.assertEquals(-1L, FormActionHostCheck.ipv4Value("mail.example.com"));
    }
}
