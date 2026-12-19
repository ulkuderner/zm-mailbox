/*
 * ***** BEGIN LICENSE BLOCK *****
 * Zimbra Collaboration Suite Server
 * Copyright (C) 2006, 2007, 2008, 2009, 2010, 2011, 2013, 2014, 2015, 2016, 2019 Synacor, Inc.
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

import com.zimbra.common.account.Key.DataSourceBy;
import com.zimbra.common.account.ZAttrProvisioning.DataSourceAuthMechanism;
import com.zimbra.soap.admin.type.DataSourceType;
import com.zimbra.common.localconfig.LC;
import com.zimbra.common.service.ServiceException;
import com.zimbra.common.soap.Element;
import com.zimbra.common.soap.MailConstants;
import com.zimbra.common.util.SystemUtil;
import com.zimbra.cs.account.Account;
import com.zimbra.cs.account.DataSource;
import com.zimbra.cs.account.Provisioning;
import com.zimbra.cs.datasource.DataSourceManager;
import com.zimbra.soap.ZimbraSoapContext;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.HashMap;
import java.util.Map;


public class TestDataSource extends MailDocumentHandler {

    @Override
    public Element handle(Element request, Map<String, Object> context)
    throws ServiceException {
        ZimbraSoapContext zsc = getZimbraSoapContext(context);
        Provisioning prov = Provisioning.getInstance();
        Account account = getRequestedAccount(zsc);
        
        if (!canModifyOptions(zsc, account))
            throw ServiceException.PERM_DENIED("can not modify options");

        // Parse request
        Element eDataSource = CreateDataSource.getDataSourceElement(request);
        DataSourceType type = DataSourceType.fromString(eDataSource.getName());

        String error = testDataSource(prov, account, eDataSource, type);

        Element response = zsc.createElement(MailConstants.TEST_DATA_SOURCE_RESPONSE);
        eDataSource = response.addElement(type.toString());
        if (error == null) {
            eDataSource.addAttribute(MailConstants.A_DS_SUCCESS, true);
        } else {
            eDataSource.addAttribute(MailConstants.A_DS_SUCCESS, false);
            eDataSource.addAttribute(MailConstants.A_DS_ERROR, error);
        }
        
        return response;
    }

    static String testDataSource(Provisioning prov, Account account, Element eDataSource, DataSourceType type)
            throws ServiceException {
        Map<String, Object> testAttrs = new HashMap<String, Object>();
        String testId = "TestId";

        String id = eDataSource.getAttribute(MailConstants.A_ID, null);
        String password = null;
        if (id != null) {
            // Testing existing data source
            DataSource dsOrig = prov.get(account, DataSourceBy.id, id);
            Map<String, Object> origAttrs = dsOrig.getAttrs();
            for (String key : origAttrs.keySet()) {
                if (key.equals(Provisioning.A_zimbraDataSourcePassword)) {
                    password = dsOrig.getDecryptedPassword();
                } else {
                    testAttrs.put(key, dsOrig.getAttr(key));
                }
            }
        }

        // Get values from SOAP request.  If testing an existing data source,
        // values in the request override the persisted values.
        String value = eDataSource.getAttribute(MailConstants.A_DS_HOST, null);
        if (value != null) {
            testAttrs.put(Provisioning.A_zimbraDataSourceHost, value);
        }
        value = eDataSource.getAttribute(MailConstants.A_DS_PORT, null);
        if (value != null) {
            testAttrs.put(Provisioning.A_zimbraDataSourcePort, value);
        }
        value = eDataSource.getAttribute(MailConstants.A_DS_CONNECTION_TYPE, null);
        if (value != null) {
            testAttrs.put(Provisioning.A_zimbraDataSourceConnectionType, value);
        }
        value = eDataSource.getAttribute(MailConstants.A_DS_USERNAME, null);
        if (value != null) {
            testAttrs.put(Provisioning.A_zimbraDataSourceUsername, value);
        }
        value = eDataSource.getAttribute(MailConstants.A_DS_PASSWORD, null);
        if (value != null) {
            password = value;
        }
        value = eDataSource.getAttribute(MailConstants.A_DS_LEAVE_ON_SERVER, null);
        if (value != null) {
            testAttrs.put(Provisioning.A_zimbraDataSourceLeaveOnServer, value.toUpperCase());
        }
        value = eDataSource.getAttribute(MailConstants.A_FOLDER, null);
        if (value != null) {
            testAttrs.put(Provisioning.A_zimbraDataSourceFolderId, value);
        }
        value = eDataSource.getAttribute(MailConstants.A_DS_OAUTH_TOKEN, null);
        if (value != null) {
            testAttrs.put(Provisioning.A_zimbraDataSourceOAuthToken, DataSource.encryptData(testId, value));
            testAttrs.put(Provisioning.A_zimbraDataSourceAuthMechanism, DataSourceAuthMechanism.XOAUTH2.name());
        }
        if (password != null) {
            // Password has to be encrypted explicitly since this is a temporary object.
            // The current implementation of LdapDataSource doesn't perform encryption until
            // the DataSource is saved.
            testAttrs.put(Provisioning.A_zimbraDataSourcePassword, DataSource.encryptData(testId, password));
        }

        value = eDataSource.getAttribute(MailConstants.A_DS_SMTP_PASSWORD, null);
        if (value != null) {
            // Again password has to be encrypted explicitly.
            testAttrs.put(Provisioning.A_zimbraDataSourceSmtpAuthPassword, DataSource.encryptData(testId, value));
        }

        // import class
        value = eDataSource.getAttribute(MailConstants.A_DS_IMPORT_CLASS, DataSourceManager.getDefaultImportClass(type));
        if (value != null) {
        	testAttrs.put(Provisioning.A_zimbraDataSourceImportClassName, value);
        }

        // SMTP attributes
        CreateDataSource.processSmtpAttrs(testAttrs, eDataSource, true, testId);

        // Common optional attributes
        ModifyDataSource.processCommonOptionalAttrs(account, testAttrs, eDataSource);

        // Perform test and assemble response

        checkHost((String) testAttrs.get(Provisioning.A_zimbraDataSourceHost));
        DataSource ds = new DataSource(account, type, "Test", testId, testAttrs, null);

        String error = null;
        try {
        	DataSourceManager.test(ds);
        } catch (ServiceException x) {
        	Throwable t = SystemUtil.getInnermostException(x);
        	error = t.getMessage();
        	if (error == null) {
        		error = "datasource test failed";
            }
        }
        return error;
    }
    
    public static void testDataSourceConnection(Provisioning prov, Element eDataSource, DataSourceType type,
        Account account) throws ServiceException {
        String error = testDataSource(prov, account, eDataSource, type);
        if (error != null) {
            throw ServiceException.INVALID_REQUEST("DataSource test failed with error: " + error,
                null);
        }
    }

    /**
     * CVE-2026-93632: kullanicinin veri kaynagi (test, olusturma, degistirme) sunucu icindeki/ic agdaki adreslere
     * baglanti actiramaz: loopback, joker, link-local (169.254.169.254 metadata dahil), multicast, ozel ag
     * (RFC 1918, fec0::/10, ULA fc00::/7), CGNAT 100.64/10, 0/8, 240/4, IPv4-mapped bicimleri (Java Inet4'e cevirir).
     * Ad cozulemezse reddedilir (fail-closed). Ic IMAP/POP sunucusundan aktarim gerekiyorsa:
     * zmlocalconfig -e zimbra_datasource_block_internal_hosts=false (varsayilan true).
     * shortcut: adres kayit/test aninda dogrulanir, baglanti aninda degil (DNS rebinding); tam koruma posta
     * sunucusu cikis guvenlik duvari. Baglayicilarin (IMAP/POP3/SMTP/CalDAV) her biri ayri yol; tekine indirmek genis degisiklik.
     */
    static void checkHost(String host) throws ServiceException {
        if (host == null || host.trim().isEmpty() || !LC.zimbra_datasource_block_internal_hosts.booleanValue()) {
            return;
        }
        InetAddress[] addrs;
        try {
            addrs = InetAddress.getAllByName(host.trim());
        } catch (UnknownHostException e) {
            throw ServiceException.INVALID_REQUEST("data source host cannot be resolved: " + host, null);
        }
        for (InetAddress a : addrs) {
            if (isInternalAddress(a)) {
                throw ServiceException.INVALID_REQUEST("data source host not allowed: " + host, null);
            }
        }
    }

    static boolean isInternalAddress(InetAddress a) {
        if (a.isLoopbackAddress() || a.isAnyLocalAddress() || a.isLinkLocalAddress() || a.isMulticastAddress()
                || a.isSiteLocalAddress()) {
            return true;
        }
        byte[] b = a.getAddress();
        if (b.length == 4) {
            int b0 = b[0] & 0xff, b1 = b[1] & 0xff;
            return b0 == 0 || b0 >= 240 || (b0 == 100 && (b1 & 0xc0) == 64) || (b0 == 198 && (b1 & 0xfe) == 18);
        }
        if ((b[0] & 0xfe) == 0xfc) {
            return true; // ULA fc00::/7
        }
        boolean v4tail = true; // ::a.b.c.d (IPv4-compatible) ve 64:ff9b::/96 (NAT64) gomulu IPv4
        for (int i = 0; i < 12; i++) {
            if (b[i] != 0) {
                v4tail = false;
                break;
            }
        }
        boolean nat64 = (b[0] & 0xff) == 0 && (b[1] & 0xff) == 0x64 && (b[2] & 0xff) == 0xff && (b[3] & 0xff) == 0x9b;
        if (v4tail || nat64) {
            try {
                return isInternalAddress(InetAddress.getByAddress(java.util.Arrays.copyOfRange(b, 12, 16)));
            } catch (UnknownHostException e) {
                return true;
            }
        }
        return false;
    }
}
