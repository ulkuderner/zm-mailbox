/*
 * ***** BEGIN LICENSE BLOCK *****
 * Zimbra Collaboration Suite Server
 * Copyright (C) 2026 Caglar Ulkuderner <caglar@profelis.com.tr>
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

import java.io.Closeable;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Executor;

import org.apache.curator.framework.CuratorFramework;
import org.apache.curator.framework.state.ConnectionState;
import org.apache.curator.framework.state.ConnectionStateListener;
import org.apache.curator.x.discovery.ServiceInstance;
import org.apache.curator.x.discovery.details.ServiceDiscoveryImpl;

import com.zimbra.common.util.ZimbraLog;

/**
 * AlwaysOn mailbox service registry in ZooKeeper (/service/mailbox/&lt;instance id&gt;), used by
 * CuratorManager.
 *
 * Zimbra 10 ships curator 2.0.1-incubating with Jackson 2 and Guava 28 only. In that combination
 * three curator paths cannot run, so they are not used:
 * <ul>
 * <li>ServiceDiscoveryBuilder.builder(Class) constructs a JsonInstanceSerializer (Jackson 1,
 *     org.codehaus.jackson) as its default serializer: NoClassDefFoundError. ServiceDiscoveryImpl
 *     is constructed directly with {@link ServiceInstanceJsonSerializer} (same JSON format).</li>
 * <li>ServiceDiscoveryImpl.start() and ServiceCacheImpl's constructor call
 *     ListenerContainer.addListener(listener), which uses MoreExecutors.sameThreadExecutor()
 *     (removed in Guava 21): NoSuchMethodError. The connection listener that re-registers the
 *     local instance after a reconnect is added here with an explicit executor, and the active
 *     servers are read from ZooKeeper (queryForInstances) instead of a ServiceCache.</li>
 * <li>(packaging, not code) zkclient-0.1.0.jar bundles an old org.apache.zookeeper that needs log4j 1
 *     and shadows zookeeper-3.4.5.jar in WEB-INF/lib; zmpatch ships zkclient without that copy.</li>
 * <li>CuratorFramework.close() reaches Closeables.closeQuietly(Closeable) (removed in Guava 23):
 *     NoSuchMethodError. {@link #closeClient} unregisters first, then treats that error as
 *     closed.</li>
 * </ul>
 */
public class MailboxServiceRegistry implements Closeable {

    static final String BASE_PATH = "/service";

    private static final Executor SAME_THREAD = new Executor() {
        @Override
        public void execute(Runnable r) {
            r.run();
        }
    };

    private final CuratorFramework client;
    private final String serviceName;
    private final ServiceInstance<Service> thisInstance;
    private final ServiceDiscoveryImpl<Service> discovery;
    private volatile boolean registered = false;
    private volatile boolean started = false;

    private final ConnectionStateListener reRegister = new ConnectionStateListener() {
        @Override
        public void stateChanged(CuratorFramework c, ConnectionState newState) {
            if (newState == ConnectionState.RECONNECTED && registered) {
                try {
                    // ephemeral node is gone after a session expiry; NodeExists is handled by curator
                    discovery.registerService(thisInstance);
                } catch (Exception e) {
                    ZimbraLog.misc.warn("could not re-register %s in ZooKeeper", thisInstance.getId(), e);
                }
            }
        }
    };

    public MailboxServiceRegistry(CuratorFramework client, String serviceName, ServiceInstance<Service> thisInstance) {
        this.client = client;
        this.serviceName = serviceName;
        this.thisInstance = thisInstance;
        this.discovery = new ServiceDiscoveryImpl<Service>(client, BASE_PATH,
                new ServiceInstanceJsonSerializer<Service>(Service.class), thisInstance);
    }

    /** replaces ServiceDiscovery.start() + ServiceCache.start(); call after client.start() succeeded */
    public void start() {
        client.getConnectionStateListenable().addListener(reRegister, SAME_THREAD);
        started = true;
    }

    /** false until start(): CuratorManager.start() failed or was not called (e.g. mailboxd startup error) */
    public boolean isStarted() {
        return started;
    }

    public void registerLocalService() throws Exception {
        if (!started) {
            throw new IllegalStateException("ZooKeeper client not started; local server not registered");
        }
        discovery.registerService(thisInstance);
        registered = true;
    }

    /** server ids (Service payload) of the registered mailbox instances, read from ZooKeeper */
    public Set<String> getActiveServers() throws Exception {
        Set<String> ids = new HashSet<String>();
        if (!started) {
            ZimbraLog.misc.warn("ZooKeeper client not started; no active servers reported");
            return ids;
        }
        for (ServiceInstance<Service> si : discovery.queryForInstances(serviceName)) {
            if (si.getPayload() != null) {
                ids.add(si.getPayload().getService());
            }
        }
        return ids;
    }

    public void unregisterService(String serverId) throws Exception {
        if (!started) {
            ZimbraLog.misc.warn("ZooKeeper client not started; cannot unregister %s", serverId);
            return;
        }
        for (ServiceInstance<Service> si : discovery.queryForInstances(serviceName)) {
            if (si.getPayload() != null && serverId.equals(si.getPayload().getService())) {
                discovery.unregisterService(si);
                if (si.getId().equals(thisInstance.getId())) {
                    registered = false;
                }
                break;
            }
        }
    }

    /** unregisters the local instance (deletes its node) and removes the connection listener */
    @Override
    public void close() {
        registered = false;
        if (!started) {
            return;
        }
        started = false;
        client.getConnectionStateListenable().removeListener(reRegister);
        try {
            discovery.close();
        } catch (Exception e) {
            ZimbraLog.misc.warn("closing ZooKeeper service discovery", e);
        }
    }

    /** CuratorFramework.close() with Guava 28: see class comment */
    public static void closeClient(CuratorFramework client) {
        try {
            client.close();
        } catch (LinkageError e) {
            ZimbraLog.misc.info("curator client close: %s (curator 2.0.1 / Guava mismatch); ZooKeeper session ends with the JVM", e.toString());
        } catch (Exception e) {
            ZimbraLog.misc.warn("closing ZooKeeper client", e);
        }
    }
}
