package com.cyberas.service;

import com.cyberas.api.dto.RawFinding;
import com.cyberas.domain.Asset;
import com.cyberas.domain.ScanFinding;
import com.cyberas.domain.ScanJob;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;

/**
 * Converts tool-specific findings (Nmap, Nessus, Wazuh, ZAP) into normalized
 * {@link ScanFinding} records with a stable fingerprint for cross-scan
 * comparison.
 */
@ApplicationScoped
public class FindingNormalizer {

    @Inject
    RiskEngine riskEngine;

    public ScanFinding normalize(ScanJob scan, Asset asset, RawFinding raw) {
        ScanFinding finding = new ScanFinding();
        finding.scanId = scan.id;
        finding.assetId = asset.id;
        finding.missionId = scan.missionId;
        finding.title = raw.title != null ? raw.title
                : raw.pluginName != null ? raw.pluginName : "Constatation " + scan.tool;
        finding.description = raw.description;
        finding.cvssScore = raw.cvssScore;
        finding.cvssVector = raw.cvssVector;
        finding.cve = normalizeCve(raw.cve);
        finding.cwe = raw.cwe;
        finding.evidence = raw.evidence;
        finding.remediation = raw.remediation != null ? raw.remediation : raw.solution;
        finding.port = raw.port;
        finding.protocol = raw.protocol;
        finding.pluginId = raw.pluginId;
        finding.source = raw.source != null ? raw.source : scan.tool.name();
        finding.severity = resolveSeverity(raw);
        finding.fingerprint = fingerprint(asset.id, finding);
        finding.firstSeen = Instant.now();
        finding.lastSeen = Instant.now();
        return finding;
    }

    public ScanFinding.Severity resolveSeverity(RawFinding raw) {
        if (raw.cvssScore != null) {
            return riskEngine.severityFromCvss(raw.cvssScore);
        }
        if (raw.severity == null) {
            return ScanFinding.Severity.INFO;
        }
        String value = raw.severity.trim().toUpperCase();
        try {
            return ScanFinding.Severity.valueOf(value);
        } catch (IllegalArgumentException ignored) {
            // fall through to numeric / tool-specific values
        }
        return switch (value) {
            case "4" -> ScanFinding.Severity.CRITICAL;
            case "3" -> ScanFinding.Severity.HIGH;
            case "2" -> ScanFinding.Severity.MEDIUM;
            case "1" -> ScanFinding.Severity.LOW;
            default -> value.startsWith("CRIT") ? ScanFinding.Severity.CRITICAL
                    : value.startsWith("HIGH") || value.startsWith("ELEV") ? ScanFinding.Severity.HIGH
                    : value.startsWith("MED") || value.startsWith("MOY") ? ScanFinding.Severity.MEDIUM
                    : value.startsWith("LOW") || value.startsWith("FAIB") ? ScanFinding.Severity.LOW
                    : ScanFinding.Severity.INFO;
        };
    }

    public String fingerprint(Long assetId, ScanFinding finding) {
        String key = assetId + "|" + finding.source + "|"
                + (finding.pluginId != null ? finding.pluginId : finding.title) + "|"
                + (finding.cve != null ? finding.cve : "") + "|"
                + (finding.port != null ? finding.port : "");
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(key.getBytes())).substring(0, 40);
        } catch (Exception e) {
            return Integer.toHexString(key.hashCode());
        }
    }

    private String normalizeCve(String cve) {
        if (cve == null || cve.isBlank()) {
            return null;
        }
        String normalized = cve.trim().toUpperCase();
        return normalized.startsWith("CVE-") ? normalized : "CVE-" + normalized;
    }
}
