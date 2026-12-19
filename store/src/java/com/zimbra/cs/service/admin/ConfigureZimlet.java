/*
 * ***** BEGIN LICENSE BLOCK *****
 * Zimbra Collaboration Suite Server
 * Copyright (C) 2005, 2006, 2007, 2008, 2009, 2010, 2013, 2014, 2016 Synacor, Inc.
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
package com.zimbra.cs.service.admin;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.zimbra.common.account.Key;
import com.zimbra.common.service.ServiceException;
import com.zimbra.common.soap.AdminConstants;
import com.zimbra.common.soap.Element;
import com.zimbra.common.soap.MailConstants;
import com.zimbra.common.util.ByteUtil;
import com.zimbra.cs.account.AccountServiceException;
import com.zimbra.cs.account.Cos;
import com.zimbra.cs.account.Provisioning;
import com.zimbra.cs.account.Zimlet;
import com.zimbra.cs.account.accesscontrol.AdminRight;
import com.zimbra.cs.account.accesscontrol.Rights.Admin;
import com.zimbra.cs.mailbox.MailServiceException;
import com.zimbra.cs.service.FileUploadServlet;
import com.zimbra.cs.service.FileUploadServlet.Upload;
import com.zimbra.cs.zimlet.ZimletConfig;
import com.zimbra.cs.zimlet.ZimletException;
import com.zimbra.cs.zimlet.ZimletUtil;
import com.zimbra.soap.ZimbraSoapContext;

public class ConfigureZimlet extends AdminDocumentHandler {

	@Override
	public Element handle(Element request, Map<String, Object> context) throws ServiceException {

		ZimbraSoapContext zsc = getZimbraSoapContext(context);
        Element content = request.getElement(MailConstants.E_CONTENT);
        String attachment = content.getAttribute(MailConstants.A_ATTACHMENT_ID, null);
        Upload up = FileUploadServlet.fetchUpload(zsc.getAuthtokenAccountId(), attachment, zsc.getAuthToken());
        if (up == null) {
            throw MailServiceException.NO_SUCH_UPLOAD(attachment);
        }

        Element response = zsc.createElement(AdminConstants.CONFIGURE_ZIMLET_RESPONSE);
		try {
			byte[] blob = ByteUtil.getContent(up.getInputStream(), 0);
			String config = new String(blob);
			checkConfigRights(zsc, context, new ZimletConfig(config));
			ZimletUtil.installConfig(config);
		} catch (IOException ioe) {
			throw ServiceException.FAILURE("cannot configure", ioe);
		} catch (ZimletException ze) {
			throw ServiceException.FAILURE("cannot configure", ze);
		} finally {
			FileUploadServlet.deleteUpload(up);
		}
		return response;
	}

	/**
	 * CVE-2026-93639: ZimletUtil.installConfig overwrites zimbraZimletHandlerConfig on the zimlet entry and,
	 * if the config has an allowedDomains property, adds them to zimbraProxyAllowedDomains of the default
	 * cos (/service/proxy allowlist). Both used to be unchecked (checkRightTODO), so any delegated admin
	 * could change them. Require the attribute rights for exactly those changes.
	 */
	private void checkConfigRights(ZimbraSoapContext zsc, Map<String, Object> context, ZimletConfig zc)
	throws ServiceException {
	    Provisioning prov = Provisioning.getInstance();
	    String zimletName = zc.getName();
	    Zimlet zimlet = zimletName == null ? null : prov.getZimlet(zimletName);
	    if (zimlet == null) {
	        throw AccountServiceException.NO_SUCH_ZIMLET(zimletName);
	    }
	    Map<String, String> zimletAttrs = new HashMap<String, String>();
	    zimletAttrs.put(Provisioning.A_zimbraZimletHandlerConfig, null);
	    checkRight(zsc, context, zimlet, zimletAttrs);

	    if (zc.getConfigValue(ZimletUtil.ZIMLET_ALLOWED_DOMAINS) != null) {
	        Cos cos = prov.get(Key.CosBy.name, DEFAULT_COS);
	        if (cos == null) {
	            throw AccountServiceException.NO_SUCH_COS(DEFAULT_COS);
	        }
	        Map<String, String> cosAttrs = new HashMap<String, String>();
	        cosAttrs.put(Provisioning.A_zimbraProxyAllowedDomains, null);
	        checkRight(zsc, context, cos, cosAttrs);
	    }
	}

	// ZimletUtil.installConfig always writes allowedDomains to this cos
	private static final String DEFAULT_COS = "default";

	@Override
	public void docRights(List<AdminRight> relatedRights, List<String> notes) {
	    relatedRights.add(Admin.R_modifyZimlet);
	    relatedRights.add(Admin.R_modifyCos);
	    notes.add("Needs right to set " + Provisioning.A_zimbraZimletHandlerConfig +
	            " on the zimlet named in the uploaded config.");
	    notes.add("If the config has an allowedDomains property, also needs right to set " +
	            Provisioning.A_zimbraProxyAllowedDomains + " on the default cos.");
    }
}
