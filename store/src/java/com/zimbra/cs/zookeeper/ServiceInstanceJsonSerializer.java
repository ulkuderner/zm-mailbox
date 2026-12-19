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

import java.io.IOException;
import java.util.Iterator;

import org.apache.curator.x.discovery.ServiceInstance;
import org.apache.curator.x.discovery.ServiceInstanceBuilder;
import org.apache.curator.x.discovery.ServiceType;
import org.apache.curator.x.discovery.UriSpec;
import org.apache.curator.x.discovery.details.InstanceSerializer;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Curator service discovery serializer built on Jackson 2.
 *
 * curator-x-discovery 2.0.1-incubating ships only JsonInstanceSerializer, which needs Jackson 1
 * (org.codehaus.jackson); Zimbra 10 ships Jackson 2 only, so constructing it fails with
 * NoClassDefFoundError and the SOAP servlet does not start when zimbraAlwaysOnClusterId is set.
 *
 * The JSON written and read here is the JsonInstanceSerializer format, so nodes using either
 * serializer can read each other's registrations:
 * <pre>
 * {"name":..,"id":..,"address":..,"port":..,"sslPort":..,
 *  "payload":{"@class":"com.zimbra.cs.zookeeper.Service","service":..},
 *  "registrationTimeUTC":..,"serviceType":"DYNAMIC","uriSpec":null|{"parts":[{"value":..,"variable":..}]}}
 * </pre>
 * The payload "@class" property (Jackson 1 @JsonTypeInfo(use=CLASS) on ServiceInstance.getPayload)
 * is written for compatibility but ignored on read: the payload is always bound to the configured
 * payload class, never to a class name taken from ZooKeeper data.
 */
public class ServiceInstanceJsonSerializer<T> implements InstanceSerializer<T> {

    static final String NAME = "name";
    static final String ID = "id";
    static final String ADDRESS = "address";
    static final String PORT = "port";
    static final String SSL_PORT = "sslPort";
    static final String PAYLOAD = "payload";
    static final String REGISTRATION_TIME_UTC = "registrationTimeUTC";
    static final String SERVICE_TYPE = "serviceType";
    static final String URI_SPEC = "uriSpec";
    static final String PAYLOAD_CLASS = "@class";
    static final String URI_SPEC_PARTS = "parts";
    static final String URI_SPEC_PART_VALUE = "value";
    static final String URI_SPEC_PART_VARIABLE = "variable";

    private final ObjectMapper mapper;
    private final Class<T> payloadClass;

    public ServiceInstanceJsonSerializer(Class<T> payloadClass) {
        this.payloadClass = payloadClass;
        this.mapper = new ObjectMapper();
        this.mapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    }

    @Override
    public byte[] serialize(ServiceInstance<T> instance) throws Exception {
        ObjectNode root = mapper.createObjectNode();
        root.put(NAME, instance.getName());
        root.put(ID, instance.getId());
        root.put(ADDRESS, instance.getAddress());
        root.put(PORT, instance.getPort());
        root.put(SSL_PORT, instance.getSslPort());
        root.set(PAYLOAD, payloadToTree(instance.getPayload()));
        root.put(REGISTRATION_TIME_UTC, instance.getRegistrationTimeUTC());
        ServiceType type = instance.getServiceType();
        if (type == null) {
            root.putNull(SERVICE_TYPE);
        } else {
            root.put(SERVICE_TYPE, type.name());
        }
        root.set(URI_SPEC, uriSpecToTree(instance.getUriSpec()));
        return mapper.writeValueAsBytes(root);
    }

    @Override
    public ServiceInstance<T> deserialize(byte[] bytes) throws Exception {
        JsonNode root = mapper.readTree(bytes);
        if (root == null || !root.isObject()) {
            throw new IOException("service instance is not a JSON object");
        }
        String name = text(root, NAME);
        String id = text(root, ID);
        if (name == null || id == null) {
            throw new IOException("service instance without name or id");
        }
        // builder() pre-fills address/id/registration time; every field present in the JSON overrides them
        ServiceInstanceBuilder<T> builder = ServiceInstance.<T>builder();
        builder.name(name).id(id).address(text(root, ADDRESS));
        JsonNode node = root.get(PORT);
        if (present(node)) {
            builder.port(node.asInt());
        }
        node = root.get(SSL_PORT);
        if (present(node)) {
            builder.sslPort(node.asInt());
        }
        node = root.get(REGISTRATION_TIME_UTC);
        if (present(node)) {
            builder.registrationTimeUTC(node.asLong());
        }
        String type = text(root, SERVICE_TYPE);
        if (type != null) {
            builder.serviceType(ServiceType.valueOf(type));
        }
        builder.uriSpec(treeToUriSpec(root.get(URI_SPEC)));
        builder.payload(treeToPayload(root.get(PAYLOAD)));
        return builder.build();
    }

    private JsonNode payloadToTree(T payload) {
        if (payload == null) {
            return NullNode.getInstance();
        }
        JsonNode value = mapper.valueToTree(payload);
        if (!value.isObject()) {
            return value;
        }
        ObjectNode typed = mapper.createObjectNode();
        typed.put(PAYLOAD_CLASS, payload.getClass().getName());
        typed.setAll((ObjectNode) value);
        return typed;
    }

    private T treeToPayload(JsonNode node) throws IOException {
        if (!present(node)) {
            return null;
        }
        if (node.isObject()) {
            ObjectNode copy = ((ObjectNode) node).deepCopy();
            copy.remove(PAYLOAD_CLASS);
            node = copy;
        }
        return mapper.treeToValue(node, payloadClass);
    }

    private JsonNode uriSpecToTree(UriSpec spec) {
        if (spec == null) {
            return NullNode.getInstance();
        }
        ObjectNode obj = mapper.createObjectNode();
        ArrayNode parts = obj.putArray(URI_SPEC_PARTS);
        for (UriSpec.Part part : spec.getParts()) {
            ObjectNode p = parts.addObject();
            p.put(URI_SPEC_PART_VALUE, part.getValue());
            p.put(URI_SPEC_PART_VARIABLE, part.isVariable());
        }
        return obj;
    }

    private static UriSpec treeToUriSpec(JsonNode node) {
        if (!present(node) || !node.isObject()) {
            return null;
        }
        UriSpec spec = new UriSpec();
        JsonNode parts = node.get(URI_SPEC_PARTS);
        if (parts != null && parts.isArray()) {
            for (Iterator<JsonNode> it = parts.elements(); it.hasNext(); ) {
                JsonNode p = it.next();
                spec.add(new UriSpec.Part(text(p, URI_SPEC_PART_VALUE),
                        p.path(URI_SPEC_PART_VARIABLE).asBoolean(false)));
            }
        }
        return spec;
    }

    private static boolean present(JsonNode node) {
        return node != null && !node.isNull() && !node.isMissingNode();
    }

    private static String text(JsonNode obj, String field) {
        JsonNode node = obj.get(field);
        return present(node) ? node.asText() : null;
    }
}
