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

/** ZS-166 port: normallestirilmis dagitim html/xml turlerinde asla noop'a dusmez. */
public class DefangFactoryFailClosedTest {

    private static void defanged(String ct) {
        Assert.assertTrue(ct, DefangFactory.needsDefang(ct));
    }

    private static void plain(String ct) {
        Assert.assertFalse(ct, DefangFactory.needsDefang(ct));
    }

    @Test
    public void htmlVariants() {
        defanged("text/html");
        defanged("TEXT/HTML; charset=utf-8");
        defanged("text/html (yorum)");
        defanged("text/htmlx");
        defanged("text/x-html");
        defanged("application/foo+html");
        defanged("text/");
        defanged("bozuk");
        defanged("  text/html");
        defanged("TeXt/HtMl ; charset=\"utf-8\"");
        Assert.assertFalse(DefangFactory.getDefanger("TEXT/HTML; charset=utf-8") instanceof XHtmlDefang);
    }

    @Test
    public void xmlVariants() {
        Assert.assertTrue(DefangFactory.getDefanger("application/xml") instanceof XHtmlDefang);
        Assert.assertTrue(DefangFactory.getDefanger("Application/Foo+XML; x=1") instanceof XHtmlDefang);
        Assert.assertTrue(DefangFactory.getDefanger("image/svg+xml") instanceof XHtmlDefang);
        Assert.assertTrue(DefangFactory.getDefanger("text/xml") instanceof XHtmlDefang);
        defanged("application/xhtml+xml");
        // XML ailesi HTML'den once: tarayici text/html+xml'i XML olarak isleyebilir
        Assert.assertTrue(DefangFactory.getDefanger("text/html+xml") instanceof XHtmlDefang);
        Assert.assertTrue(DefangFactory.getDefanger(" Text/HTML+XML ; charset=utf-8") instanceof XHtmlDefang);
        Assert.assertTrue(DefangFactory.getDefanger("APPLICATION/XML (yorum)") instanceof XHtmlDefang);
    }

    @Test
    public void nonScriptable() {
        plain(null);
        plain("text/plain");
        plain("application/pdf");
        plain("image/png");
        plain("application/vnd.openxmlformats-officedocument.wordprocessingml.document");
    }
}
