package com.cyberas.service;

import com.cyberas.domain.Asset;
import com.cyberas.domain.ScanJob;
import jakarta.enterprise.context.ApplicationScoped;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Declares which scan tools exist, which profiles they accept, which asset
 * types they can target and whether the underlying integration is configured.
 */
@ApplicationScoped
public class ScanToolCatalog {

    private static final Map<ScanJob.Tool, List<String>> PROFILES = Map.of(
            ScanJob.Tool.NMAP, List.of("discovery", "quick", "full", "service-version"),
            ScanJob.Tool.NESSUS, List.of("basic-network", "web-app", "compliance"),
            ScanJob.Tool.WAZUH, List.of("agent-health", "alerts", "vulnerability-detector"),
            ScanJob.Tool.ZAP, List.of("passive", "baseline", "active-api"));

    private static final Map<ScanJob.Tool, Set<Asset.Type>> SUPPORTED_ASSETS = Map.of(
            ScanJob.Tool.NMAP, Set.of(Asset.Type.SERVER, Asset.Type.WORKSTATION, Asset.Type.NETWORK,
                    Asset.Type.CONTAINER, Asset.Type.CLOUD, Asset.Type.DOMAIN, Asset.Type.DATABASE),
            ScanJob.Tool.NESSUS, Set.of(Asset.Type.SERVER, Asset.Type.WORKSTATION, Asset.Type.NETWORK,
                    Asset.Type.DATABASE, Asset.Type.CONTAINER, Asset.Type.CLOUD, Asset.Type.APPLICATION),
            ScanJob.Tool.WAZUH, Set.of(Asset.Type.SERVER, Asset.Type.WORKSTATION, Asset.Type.CONTAINER, Asset.Type.CLOUD),
            ScanJob.Tool.ZAP, Set.of(Asset.Type.APPLICATION, Asset.Type.API, Asset.Type.URL, Asset.Type.DOMAIN));

    private static final Map<ScanJob.Tool, String> DESCRIPTIONS = Map.of(
            ScanJob.Tool.NMAP, "Découverte réseau, ports ouverts, services, versions et OS",
            ScanJob.Tool.NESSUS, "Scan de vulnérabilités authentifié et conformité (API Nessus)",
            ScanJob.Tool.WAZUH, "Surveillance sécurité des endpoints, alertes et agents (API Wazuh)",
            ScanJob.Tool.ZAP, "Analyse dynamique des applications et API Web (API OWASP ZAP)");

    @ConfigProperty(name = "cyberas.n8n.base-url")
    Optional<String> n8nBaseUrl;

    @ConfigProperty(name = "cyberas.nessus.url")
    Optional<String> nessusUrl;

    @ConfigProperty(name = "cyberas.wazuh.url")
    Optional<String> wazuhUrl;

    @ConfigProperty(name = "cyberas.zap.url")
    Optional<String> zapUrl;

    public List<String> profiles(ScanJob.Tool tool) {
        return PROFILES.getOrDefault(tool, List.of());
    }

    public boolean isProfileValid(ScanJob.Tool tool, String profile) {
        return profile != null && profiles(tool).contains(profile);
    }

    public boolean supportsAssetType(ScanJob.Tool tool, Asset.Type type) {
        return SUPPORTED_ASSETS.getOrDefault(tool, Set.of()).contains(type);
    }

    public String description(ScanJob.Tool tool) {
        return DESCRIPTIONS.getOrDefault(tool, "");
    }

    /** The orchestrator (n8n) must be reachable for any tool to run. */
    public boolean orchestratorConfigured() {
        return n8nBaseUrl.filter(url -> !url.isBlank()).isPresent();
    }

    public boolean integrationConfigured(ScanJob.Tool tool) {
        if (!orchestratorConfigured()) {
            return false;
        }
        return switch (tool) {
            case NMAP -> true;
            case NESSUS -> nessusUrl.filter(u -> !u.isBlank()).isPresent();
            case WAZUH -> wazuhUrl.filter(u -> !u.isBlank()).isPresent();
            case ZAP -> zapUrl.filter(u -> !u.isBlank()).isPresent();
        };
    }

    public String unavailableReason(ScanJob.Tool tool) {
        if (!orchestratorConfigured()) {
            return "Orchestrateur n8n non configuré (N8N_BASE_URL)";
        }
        return switch (tool) {
            case NMAP -> null;
            case NESSUS -> "Intégration Nessus non configurée (NESSUS_URL / NESSUS_ACCESS_KEY / NESSUS_SECRET_KEY)";
            case WAZUH -> "Intégration Wazuh non configurée (WAZUH_URL / WAZUH_USERNAME / WAZUH_PASSWORD)";
            case ZAP -> "Intégration OWASP ZAP non configurée (ZAP_URL / ZAP_API_KEY)";
        };
    }

    public List<ToolDescriptor> catalog() {
        return List.of(ScanJob.Tool.values()).stream()
                .map(tool -> {
                    ToolDescriptor descriptor = new ToolDescriptor();
                    descriptor.tool = tool.name();
                    descriptor.name = switch (tool) {
                        case NMAP -> "Nmap";
                        case NESSUS -> "Nessus";
                        case WAZUH -> "Wazuh";
                        case ZAP -> "OWASP ZAP";
                    };
                    descriptor.description = description(tool);
                    descriptor.profiles = profiles(tool);
                    descriptor.assetTypes = SUPPORTED_ASSETS.getOrDefault(tool, Set.of())
                            .stream().map(Enum::name).sorted().toList();
                    descriptor.available = integrationConfigured(tool);
                    descriptor.unavailableReason = descriptor.available ? null : unavailableReason(tool);
                    return descriptor;
                })
                .toList();
    }

    public static class ToolDescriptor {
        public String tool;
        public String name;
        public String description;
        public List<String> profiles;
        public List<String> assetTypes;
        public boolean available;
        public String unavailableReason;
    }
}
