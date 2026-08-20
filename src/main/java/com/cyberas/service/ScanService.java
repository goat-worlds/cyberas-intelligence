package com.cyberas.service;

import com.cyberas.api.dto.CallbackPayloads;
import com.cyberas.api.dto.DiscoveredAsset;
import com.cyberas.api.dto.RawFinding;
import com.cyberas.common.BusinessException;
import com.cyberas.common.Role;
import com.cyberas.domain.Asset;
import com.cyberas.domain.Mission;
import com.cyberas.domain.Risk;
import com.cyberas.domain.ScanFinding;
import com.cyberas.domain.ScanJob;
import com.cyberas.security.CurrentUser;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import org.jboss.logging.Logger;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Owns the scan lifecycle. Quarkus decides what may be scanned, n8n only
 * executes: a scan is created after seven mandatory checks, then dispatched to
 * n8n, and progresses through signed callbacks.
 */
@ApplicationScoped
public class ScanService {

    private static final Logger LOG = Logger.getLogger(ScanService.class);

    @Inject
    CurrentUser currentUser;

    @Inject
    ScopeValidator scopeValidator;

    @Inject
    ScanToolCatalog catalog;

    @Inject
    N8nClient n8nClient;

    @Inject
    ScanEventBus eventBus;

    @Inject
    FindingNormalizer normalizer;

    @Inject
    RiskEngine riskEngine;

    @Inject
    ControlMappingEngine controlMappingEngine;

    @Inject
    CveEnrichmentService enrichmentService;

    @Inject
    NotificationService notificationService;

    @Inject
    AuditTrailService auditTrail;

    @Inject
    MetricsService metricsService;

    /**
     * Creates a scan after validating: authenticated user, existing mission,
     * user authorization, target in perimeter, authorized asset, allowed tool,
     * valid profile.
     */
    @Transactional
    public ScanJob create(Long missionId, Long assetId, String toolName, String profile) {
        // 1. authenticated user
        if (!currentUser.isAuthenticated()) {
            throw new BusinessException(401, "UNAUTHENTICATED", "Authentification requise");
        }
        // 2. existing mission
        Mission mission = Mission.findById(missionId);
        if (mission == null) {
            throw BusinessException.notFound("Mission " + missionId + " introuvable");
        }
        // 3. authorized user
        Role role = currentUser.role();
        if (role != Role.ADMIN && role != Role.RSSI && role != Role.AUDITOR) {
            throw BusinessException.forbidden("Le rôle " + role + " ne peut pas lancer de scan");
        }
        if (mission.status == Mission.Status.CLOSED || mission.status == Mission.Status.COMPLETED) {
            throw BusinessException.badRequest("La mission est clôturée: aucun scan ne peut être lancé");
        }
        // 4/5. authorized asset belonging to the mission perimeter
        Asset asset = Asset.findById(assetId);
        if (asset == null || !missionId.equals(asset.missionId)) {
            throw BusinessException.notFound("Actif " + assetId + " introuvable dans la mission " + missionId);
        }
        if (!asset.authorized) {
            throw BusinessException.forbidden("Actif non autorisé pour l'audit");
        }
        String target = scopeValidator.resolveTarget(asset);
        if (target == null) {
            throw BusinessException.badRequest("L'actif n'a ni IP, ni hostname, ni URL: cible indéterminable");
        }
        if (!scopeValidator.isTargetAuthorized(missionId, target)) {
            throw BusinessException.forbidden("Cible " + target + " hors du périmètre autorisé de la mission");
        }
        // 6. allowed tool for this asset type
        ScanJob.Tool tool;
        try {
            tool = ScanJob.Tool.valueOf(toolName == null ? "" : toolName.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw BusinessException.badRequest("Outil inconnu: " + toolName);
        }
        if (!catalog.supportsAssetType(tool, asset.type)) {
            throw BusinessException.badRequest(tool + " ne supporte pas les actifs de type " + asset.type);
        }
        // 7. valid profile
        if (!catalog.isProfileValid(tool, profile)) {
            throw BusinessException.badRequest("Profil invalide pour " + tool + ". Profils: " + catalog.profiles(tool));
        }

        ScanJob scan = new ScanJob();
        scan.missionId = missionId;
        scan.assetId = assetId;
        scan.tool = tool;
        scan.profile = profile;
        scan.target = target;
        scan.createdBy = currentUser.id();
        scan.status = ScanJob.Status.QUEUED;
        scan.persist();

        auditTrail.record(currentUser.email(), "SCAN_CREATE", "ScanJob", String.valueOf(scan.id),
                tool + "/" + profile + " -> " + target);

        if (!catalog.integrationConfigured(tool)) {
            // Never silently simulate a scan: report the missing integration.
            scan.status = ScanJob.Status.INTEGRATION_UNAVAILABLE;
            scan.error = catalog.unavailableReason(tool);
            publish(scan, "Intégration indisponible: " + scan.error);
            return scan;
        }

        dispatch(scan, asset);
        return scan;
    }

    private void dispatch(ScanJob scan, Asset asset) {
        Map<String, Object> assetContext = new LinkedHashMap<>();
        assetContext.put("id", asset.id);
        assetContext.put("type", asset.type.name());
        assetContext.put("hostname", asset.hostname);
        assetContext.put("ip", asset.ip);
        assetContext.put("url", asset.url);
        assetContext.put("criticality", asset.criticality);
        assetContext.put("environment", asset.environment);
        try {
            Optional<String> executionId = n8nClient.triggerScan(scan.id, scan.missionId, scan.tool.name(),
                    scan.profile, scan.target, assetContext);
            scan.status = ScanJob.Status.DISPATCHED;
            scan.startedAt = Instant.now();
            executionId.ifPresent(id -> scan.externalExecutionId = id);
            publish(scan, "Scan transmis à n8n");
            notificationService.notify("SCAN_STARTED", scan.missionId, "INFO",
                    "Scan " + scan.tool + " démarré", "Cible: " + scan.target);
        } catch (Exception e) {
            scan.status = ScanJob.Status.FAILED;
            scan.error = e.getMessage();
            scan.completedAt = Instant.now();
            publish(scan, "Échec du déclenchement: " + e.getMessage());
            notificationService.notify("SCAN_FAILED", scan.missionId, "HIGH",
                    "Échec du scan " + scan.tool, String.valueOf(e.getMessage()));
        }
    }

    @Transactional
    public ScanJob cancel(Long scanId) {
        ScanJob scan = requireScan(scanId);
        if (scan.status == ScanJob.Status.COMPLETED || scan.status == ScanJob.Status.CANCELLED) {
            throw BusinessException.badRequest("Scan déjà terminé");
        }
        scan.status = ScanJob.Status.CANCELLED;
        scan.completedAt = Instant.now();
        publish(scan, "Scan annulé");
        auditTrail.record(currentUser.email(), "SCAN_CANCEL", "ScanJob", String.valueOf(scanId), null);
        return scan;
    }

    // ------------------------------------------------------------------
    // n8n callbacks
    // ------------------------------------------------------------------

    @Transactional
    public ScanJob applyStatus(Long scanId, CallbackPayloads.StatusUpdate update) {
        ScanJob scan = requireScan(scanId);
        if (update.status != null) {
            ScanJob.Status status;
            try {
                status = ScanJob.Status.valueOf(update.status.trim().toUpperCase());
            } catch (IllegalArgumentException e) {
                throw BusinessException.badRequest("Statut inconnu: " + update.status);
            }
            scan.status = status;
            if (status == ScanJob.Status.RUNNING && scan.startedAt == null) {
                scan.startedAt = Instant.now();
            }
        }
        if (update.progress != null) {
            scan.progress = Math.max(0, Math.min(100, update.progress));
        }
        if (update.externalExecutionId != null) {
            scan.externalExecutionId = update.externalExecutionId;
        }
        publish(scan, update.message);
        return scan;
    }

    /**
     * Persists a batch of normalized findings, evaluates risk, maps controls and
     * registers assets discovered during the scan.
     */
    @Transactional
    public IngestResult ingestFindings(Long scanId, CallbackPayloads.FindingsBatch batch) {
        ScanJob scan = requireScan(scanId);
        Asset scannedAsset = Asset.findById(scan.assetId);
        IngestResult result = new IngestResult();

        if (batch.discoveredAssets != null) {
            for (DiscoveredAsset discovered : batch.discoveredAssets) {
                if (registerDiscoveredAsset(scan, discovered)) {
                    result.newAssets++;
                }
            }
        }
        if (batch.findings != null) {
            for (RawFinding raw : batch.findings) {
                Asset asset = resolveAsset(scan, raw, scannedAsset);
                ScanFinding finding = normalizer.normalize(scan, asset, raw);
                enrichmentService.enrich(finding);

                ScanFinding existing = ScanFinding.find("fingerprint = ?1 and missionId = ?2",
                        finding.fingerprint, scan.missionId).firstResult();
                if (existing != null) {
                    existing.lastSeen = Instant.now();
                    existing.scanId = scan.id;
                    existing.severity = finding.severity;
                    existing.cvssScore = finding.cvssScore;
                    existing.epssScore = finding.epssScore;
                    existing.kev = finding.kev;
                    existing.evidence = finding.evidence;
                    finding = existing;
                    result.updated++;
                } else {
                    finding.persist();
                    result.created++;
                }
                Risk risk = riskEngine.evaluate(finding);
                controlMappingEngine.map(finding);
                if (finding.severity == ScanFinding.Severity.CRITICAL
                        || risk.riskLevel == Risk.Level.CRITICAL) {
                    result.criticalFindings.add(finding.title);
                }
            }
        }
        if (!result.criticalFindings.isEmpty()) {
            notificationService.notify("CRITICAL_FINDING", scan.missionId, "CRITICAL",
                    result.criticalFindings.size() + " constatation(s) critique(s)",
                    String.join(" | ", result.criticalFindings));
        }
        if (result.newAssets > 0) {
            notificationService.notify("NEW_ASSET", scan.missionId, "MEDIUM",
                    result.newAssets + " nouvel(s) actif(s) découvert(s)",
                    "Découverts par le scan " + scan.id + " (" + scan.tool + ")");
        }
        publish(scan, result.created + " constatation(s) enregistrée(s)");
        return result;
    }

    @Transactional
    public ScanJob complete(Long scanId, CallbackPayloads.Completion completion) {
        ScanJob scan = requireScan(scanId);
        boolean failed = completion.status != null && completion.status.trim().equalsIgnoreCase("FAILED");
        scan.status = failed ? ScanJob.Status.FAILED : ScanJob.Status.COMPLETED;
        scan.progress = failed ? scan.progress : 100;
        scan.completedAt = Instant.now();
        scan.error = failed ? completion.error : null;

        Asset asset = Asset.findById(scan.assetId);
        if (asset != null) {
            asset.lastScanAt = Instant.now();
        }
        if (scan.startedAt != null) {
            metricsService.recordScanDuration(Duration.between(scan.startedAt, scan.completedAt));
        }
        publish(scan, failed ? "Scan en échec: " + completion.error : "Scan terminé");
        notificationService.notify(failed ? "SCAN_FAILED" : "SCAN_COMPLETED", scan.missionId,
                failed ? "HIGH" : "INFO",
                "Scan " + scan.tool + (failed ? " en échec" : " terminé"),
                "Cible: " + scan.target + (completion.findingsCount != null
                        ? " — " + completion.findingsCount + " constatation(s)" : ""));
        auditTrail.record("n8n", failed ? "SCAN_FAILED" : "SCAN_COMPLETED", "ScanJob",
                String.valueOf(scanId), completion.error);
        return scan;
    }

    // ------------------------------------------------------------------

    private boolean registerDiscoveredAsset(ScanJob scan, DiscoveredAsset discovered) {
        String target = discovered.url != null ? discovered.url
                : discovered.ip != null ? discovered.ip : discovered.hostname;
        if (target == null) {
            return false;
        }
        Asset existing = Asset.find("missionId = ?1 and (ip = ?2 or hostname = ?3 or url = ?4)",
                scan.missionId, discovered.ip, discovered.hostname, discovered.url).firstResult();
        if (existing != null) {
            if (existing.operatingSystem == null) {
                existing.operatingSystem = discovered.operatingSystem;
            }
            return false;
        }
        Asset asset = new Asset();
        asset.missionId = scan.missionId;
        asset.ip = discovered.ip;
        asset.hostname = discovered.hostname;
        asset.url = discovered.url;
        asset.operatingSystem = discovered.operatingSystem;
        asset.discoveredByScan = scan.id;
        try {
            asset.type = discovered.type == null ? Asset.Type.SERVER
                    : Asset.Type.valueOf(discovered.type.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            asset.type = Asset.Type.SERVER;
        }
        // A discovered asset only becomes auditable once it is inside the perimeter.
        asset.authorized = scopeValidator.isTargetAuthorized(scan.missionId, target);
        asset.persist();
        LOG.infof("Asset discovered by scan %d: %s (authorized=%s)", scan.id, target, asset.authorized);
        return true;
    }

    private Asset resolveAsset(ScanJob scan, RawFinding raw, Asset fallback) {
        String host = raw.ip != null ? raw.ip : raw.hostname != null ? raw.hostname : raw.host;
        if (host != null) {
            Asset asset = Asset.find("missionId = ?1 and (ip = ?2 or hostname = ?2)", scan.missionId, host)
                    .firstResult();
            if (asset != null) {
                return asset;
            }
        }
        return fallback;
    }

    private void publish(ScanJob scan, String message) {
        eventBus.publish(ScanEventBus.ScanEvent.of(scan.id, scan.missionId, scan.tool.name(),
                scan.status.name(), scan.progress, message));
    }

    private ScanJob requireScan(Long scanId) {
        ScanJob scan = ScanJob.findById(scanId);
        if (scan == null) {
            throw BusinessException.notFound("Scan " + scanId + " introuvable");
        }
        return scan;
    }

    public static class IngestResult {
        public int created;
        public int updated;
        public int newAssets;
        public List<String> criticalFindings = new ArrayList<>();
    }
}
