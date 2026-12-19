/*
 * ***** BEGIN LICENSE BLOCK *****
 * Zimbra Collaboration Suite Server
 * Copyright (C) 2011, 2012, 2013, 2014, 2015, 2016 Synacor, Inc.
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

import com.google.common.base.Splitter;
import com.zimbra.common.localconfig.LC;
import com.zimbra.common.mime.MimeConstants;
import com.zimbra.cs.html.owasp.OwaspDefang;
import com.zimbra.cs.mime.MimeTypeNormalizer;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * This factory is used to determine the proper defanger based on content type for
 * content that can be natively displayed in most browsers and can have unsavory things
 * added to it (mostly xss script issues).
 * @author jpowers
 *
 */
public class DefangFactory {
    /**
     * The instance of the neko html defanger 
     */
    private static HtmlDefang htmlDefang = new HtmlDefang();
    
    /**
     * The xml defanger, used for xhtml and svg 
     */
    private static XHtmlDefang xhtmlDefang = new XHtmlDefang();

    /**
     * This defanger does nothing. Here for
     * backwards compatibility
     */
    private static NoopDefang noopDefang = new NoopDefang();

    /**
     * The instance of the owasp html defanger
     */
    private static OwaspDefang owaspDefang = new OwaspDefang();
    
    private static Set<String> defangXmlContentTypes;

    static {
        List<String> extensions = Splitter.on(",").omitEmptyStrings().splitToList(LC.DEFANG_XML_CONTENT_TYPES.value());
        defangXmlContentTypes = new HashSet<>(extensions);
    }

    /**
     * if content type is null, returns noopDefang which does nothing
     * 
     * @param contentType
     * @return
     */
    public static BrowserDefang getDefanger(String contentType){
        if (contentType == null) {
            return noopDefang;
        }
        // ZS-166: temizleyici yalniz kesin ayristirilmis (normallestirilmis) turden, tam eslesmeyle secilir.
        // XML ailesi HTML'den once (text/html+xml XML olarak islenir); html/xml benzeri bilinmeyen tur
        // asla noop'a dusmez (fail-closed). Bozuk Content-Type normalize'da text/html olur.
        String norm = MimeTypeNormalizer.normalize(contentType).toLowerCase(Locale.ENGLISH);
        boolean isOwaspEnabled = LC.zimbra_use_owasp_html_sanitizer.booleanValue();
        if (isXmlish(norm) ||
            norm.equals(MimeConstants.CT_TEXT_XML) ||
            norm.equals(MimeConstants.CT_APPLICATION_XHTML) ||
            norm.equals(MimeConstants.CT_IMAGE_SVG) ||
            norm.equals(MimeConstants.CT_TEXT_XML_LEGACY) ||
            isDefangXmlContentType(norm)) {
            return xhtmlDefang;
        }
        if (norm.equals(MimeConstants.CT_TEXT_HTML)) {
            return isOwaspEnabled ? owaspDefang : htmlDefang;
        }
        if (norm.equals(MimeConstants.CT_APPLICATION_ZIMBRA_DOC) ||
            norm.equals(MimeConstants.CT_APPLICATION_ZIMBRA_SLIDES) ||
            norm.equals(MimeConstants.CT_APPLICATION_ZIMBRA_SPREADSHEET)) {
            return htmlDefang;
        }
        if (norm.endsWith("+html") || (norm.startsWith("text/") && norm.contains("html"))) {
            return isOwaspEnabled ? owaspDefang : htmlDefang;
        }
        return noopDefang;
    }

    // application/xml, *+xml ve text/*xml* turleri: tarayici XML/XSLT olarak isleyebilir. Ofis belgeleri
    // (vnd.openxmlformats...) bu kurala girmez, onlar zaten satir ici cizilmez.
    private static boolean isXmlish(String norm) {
        return norm.equals("application/xml") || norm.endsWith("+xml") || (norm.startsWith("text/") && norm.contains("xml"));
    }

    /** true: bu tur satir ici sunulmadan once temizlenmeli (getDefanger noop degil). */
    public static boolean needsDefang(String contentType) {
        return contentType != null && getDefanger(contentType) != noopDefang;
    }


    public static boolean isDefangXmlContentType(String contentType) {
        return  defangXmlContentTypes.contains(contentType);
    }
}
