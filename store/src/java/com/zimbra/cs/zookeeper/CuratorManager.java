/*
 * ***** BEGIN LICENSE BLOCK *****
 * Zimbra Collaboration Suite Server
 * Copyright (C) 2013, 2014, 2016 Synacor, Inc.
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

package com.zimbra.cs.zookeeper;

import java.io.UnsupportedEncodingException;
import java.util.Set;
import java.util.TreeSet;

import org.apache.curator.RetryPolicy;
import org.apache.curator.framework.CuratorFramework;
import org.apache.curator.framework.CuratorFrameworkFactory;
import org.apache.curator.framework.recipes.locks.InterProcessSemaphoreMutex;
import org.apache.curator.retry.ExponentialBackoffRetry;
import org.apache.curator.x.discovery.ServiceInstance;

import com.zimbra.common.service.ServiceException;
import com.zimbra.cs.account.Provisioning;
import com.zimbra.cs.account.Server;

public class CuratorManager {

    private final CuratorFramework client;
    private static CuratorManager instance = null;
    private final MailboxServiceRegistry registry;
    private static boolean initialized = false;

    private static final String LOCKS = "/locks/";
    private static final String DATA = "/data/";

    private CuratorManager(String zkAddress) throws Exception {
        RetryPolicy retryPolicy = new ExponentialBackoffRetry(1000, 3);
        client = CuratorFrameworkFactory.newClient(zkAddress, retryPolicy);
        Server server = Provisioning.getInstance().getLocalServer();
        ServiceInstance<Service> thisInstance = ServiceInstance.<Service> builder()
                .name(Provisioning.SERVICE_MAILBOX)
                .payload(new Service(server.getId()))
                .build();
        // not ServiceDiscoveryBuilder/ServiceCache: they need Jackson 1 and Guava < 21 (see MailboxServiceRegistry)
        registry = new MailboxServiceRegistry(client, Provisioning.SERVICE_MAILBOX, thisInstance);
    }

    public static CuratorManager getInstance() throws ServiceException {
        if (initialized == false) {
            return createInstance();
        }
        return instance;
    }

    private synchronized static CuratorManager createInstance() throws ServiceException {
        if (initialized == false) {
            String[] servers = Provisioning.getInstance().getLocalServer().getZookeeperClientServerList();
            if (servers.length > 0) {
                TreeSet<String> tset = new TreeSet<String>(); // TreeSet provides deduping and sorting.
                for (int i = 0; i < servers.length; ++i) {
                    tset.add(servers[i].toLowerCase());
                }
                StringBuilder serverList = new StringBuilder();
                for (String s : tset) {
                    if (serverList.length() > 0) {
                        serverList.append(",");
                    }
                    serverList.append(s);
                }
                try {
                    instance = new CuratorManager(serverList.toString());
                } catch (Exception e) {
                    throw ServiceException.FAILURE("Could not initialize curator", e);
                }
            }
            initialized = true;
        }
        return instance;
    }

    public InterProcessSemaphoreMutex createLock(String id) {
        return new InterProcessSemaphoreMutex(client, LOCKS + id);
    }

    public void setData(String key, String value) throws Exception {
        byte[] data;
        try {
            data = value.getBytes("UTF-8");
        } catch (UnsupportedEncodingException e) {
            data = value.getBytes();
        }
        String path = DATA + key;
        if (client.checkExists().forPath(path) == null) {
            client.create().creatingParentsIfNeeded().forPath(path);
        }
        client.setData().forPath(DATA + key, data);
    }

    public String getData(String key) {
        try {
            byte[] data = client.getData().forPath(DATA + key);
            return new String(data, "UTF-8");
        } catch (Exception e) {
            return null;
        }
    }

    public Set<String> getActiveServers() throws Exception {
        return registry.getActiveServers();
    }

    public void unregisterService(String serverId) throws Exception {
        registry.unregisterService(serverId);
    }

    public void registerLocalService() throws Exception {
        registry.registerLocalService();
    }

    public synchronized void start() throws Exception {
        if (client != null) {
            client.start();
            registry.start();
        }
    }

    public synchronized void stop() {
        if (client != null) {
            registry.close();
            MailboxServiceRegistry.closeClient(client);
        }
    }

}
