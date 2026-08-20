package com.cyberas.service;

import com.cyberas.domain.Asset;
import com.cyberas.domain.ScopeEntry;
import jakarta.enterprise.context.ApplicationScoped;

import java.net.URI;
import java.util.List;

/**
 * Guarantees that scan targets always belong to the mission's explicitly
 * authorized perimeter. No target outside the perimeter may ever be scanned.
 */
@ApplicationScoped
public class ScopeValidator {

    public boolean isTargetAuthorized(Long missionId, String target) {
        if (target == null || target.isBlank()) {
            return false;
        }
        List<ScopeEntry> entries = ScopeEntry.list("missionId = ?1 and authorized = true", missionId);
        String normalized = target.trim().toLowerCase();
        String host = extractHost(normalized);
        for (ScopeEntry entry : entries) {
            String value = entry.value.trim().toLowerCase();
            switch (entry.kind) {
                case IP, HOSTNAME -> {
                    if (normalized.equals(value) || (host != null && host.equals(value))) {
                        return true;
                    }
                }
                case CIDR -> {
                    String candidate = host != null ? host : normalized;
                    if (cidrContains(value, candidate)) {
                        return true;
                    }
                }
                case DOMAIN -> {
                    String candidate = host != null ? host : normalized;
                    if (candidate.equals(value) || candidate.endsWith("." + value)) {
                        return true;
                    }
                }
                case URL -> {
                    if (normalized.equals(value) || normalized.startsWith(value)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    public boolean isAssetAuthorized(Long missionId, Asset asset) {
        if (asset == null || !asset.missionId.equals(missionId) || !asset.authorized) {
            return false;
        }
        String target = resolveTarget(asset);
        return target != null && isTargetAuthorized(missionId, target);
    }

    public String resolveTarget(Asset asset) {
        if (asset.url != null && !asset.url.isBlank()) {
            return asset.url;
        }
        if (asset.ip != null && !asset.ip.isBlank()) {
            return asset.ip;
        }
        if (asset.hostname != null && !asset.hostname.isBlank()) {
            return asset.hostname;
        }
        return null;
    }

    private String extractHost(String value) {
        if (value.contains("://")) {
            try {
                URI uri = URI.create(value);
                return uri.getHost() == null ? null : uri.getHost().toLowerCase();
            } catch (Exception e) {
                return null;
            }
        }
        return value;
    }

    private boolean cidrContains(String cidr, String candidateIp) {
        try {
            String[] parts = cidr.split("/");
            if (parts.length != 2) {
                return false;
            }
            long network = ipToLong(parts[0]);
            int prefix = Integer.parseInt(parts[1]);
            long candidate = ipToLong(candidateIp);
            if (network < 0 || candidate < 0 || prefix < 0 || prefix > 32) {
                return false;
            }
            long mask = prefix == 0 ? 0 : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
            return (network & mask) == (candidate & mask);
        } catch (Exception e) {
            return false;
        }
    }

    private long ipToLong(String ip) {
        String[] octets = ip.split("\\.");
        if (octets.length != 4) {
            return -1;
        }
        long result = 0;
        for (String octet : octets) {
            int value = Integer.parseInt(octet.trim());
            if (value < 0 || value > 255) {
                return -1;
            }
            result = (result << 8) | value;
        }
        return result;
    }
}
