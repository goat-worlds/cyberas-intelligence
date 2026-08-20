package com.cyberas.api;

import com.cyberas.api.dto.ScanDtos;
import com.cyberas.common.BusinessException;
import com.cyberas.common.Role;
import com.cyberas.common.Secured;
import com.cyberas.domain.Asset;
import com.cyberas.domain.AuditFinding;
import com.cyberas.domain.Control;
import com.cyberas.domain.FindingControlMapping;
import com.cyberas.domain.Mission;
import com.cyberas.domain.Remediation;
import com.cyberas.domain.Risk;
import com.cyberas.domain.ScanFinding;
import com.cyberas.domain.ScanJob;
import com.cyberas.domain.ScopeEntry;
import com.cyberas.security.CurrentUser;
import com.cyberas.service.AuditTrailService;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Path("/api/missions")
@Produces(MediaType.APPLICATION_JSON)
@Secured
public class MissionController {

    @Inject
    CurrentUser currentUser;

    @Inject
    AuditTrailService auditTrail;

    // ------------------------------------------------------------------
    // Missions
    // ------------------------------------------------------------------

    @GET
    public List<Mission> list() {
        return Mission.list("order by createdAt desc");
    }

    @POST
    @Secured({Role.ADMIN, Role.RSSI})
    @Transactional
    public Response create(Mission mission) {
        if (mission == null || mission.name == null || mission.name.isBlank()) {
            throw BusinessException.badRequest("Le nom de la mission est obligatoire");
        }
        mission.id = null;
        mission.createdBy = currentUser.id();
        mission.createdAt = Instant.now();
        if (mission.status == null) {
            mission.status = Mission.Status.DRAFT;
        }
        mission.persist();
        auditTrail.record(currentUser.email(), "MISSION_CREATE", "Mission", String.valueOf(mission.id), mission.name);
        return Response.status(201).entity(mission).build();
    }

    @GET
    @Path("/{id}")
    public Mission get(@PathParam("id") Long id) {
        return requireMission(id);
    }

    @PUT
    @Path("/{id}")
    @Secured({Role.ADMIN, Role.RSSI})
    @Transactional
    public Mission update(@PathParam("id") Long id, Mission payload) {
        Mission mission = requireMission(id);
        if (payload.name != null) mission.name = payload.name;
        if (payload.description != null) mission.description = payload.description;
        if (payload.auditType != null) mission.auditType = payload.auditType;
        if (payload.status != null) mission.status = payload.status;
        if (payload.startDate != null) mission.startDate = payload.startDate;
        if (payload.endDate != null) mission.endDate = payload.endDate;
        auditTrail.record(currentUser.email(), "MISSION_UPDATE", "Mission", String.valueOf(id), null);
        return mission;
    }

    // ------------------------------------------------------------------
    // Perimeter (scope)
    // ------------------------------------------------------------------

    @GET
    @Path("/{id}/scope")
    public List<ScopeEntry> scope(@PathParam("id") Long id) {
        requireMission(id);
        return ScopeEntry.list("missionId = ?1 order by createdAt", id);
    }

    @POST
    @Path("/{id}/scope")
    @Secured({Role.ADMIN, Role.RSSI})
    @Transactional
    public Response addScope(@PathParam("id") Long id, ScopeEntry entry) {
        requireMission(id);
        if (entry == null || entry.kind == null || entry.value == null || entry.value.isBlank()) {
            throw BusinessException.badRequest("kind et value sont obligatoires");
        }
        entry.id = null;
        entry.missionId = id;
        entry.createdAt = Instant.now();
        entry.persist();
        auditTrail.record(currentUser.email(), "SCOPE_ADD", "ScopeEntry", String.valueOf(entry.id),
                entry.kind + ":" + entry.value);
        return Response.status(201).entity(entry).build();
    }

    @DELETE
    @Path("/{id}/scope/{entryId}")
    @Secured({Role.ADMIN, Role.RSSI})
    @Transactional
    public Response removeScope(@PathParam("id") Long id, @PathParam("entryId") Long entryId) {
        requireMission(id);
        ScopeEntry entry = ScopeEntry.findById(entryId);
        if (entry == null || !entry.missionId.equals(id)) {
            throw BusinessException.notFound("Entrée de périmètre introuvable");
        }
        entry.delete();
        auditTrail.record(currentUser.email(), "SCOPE_REMOVE", "ScopeEntry", String.valueOf(entryId), entry.value);
        return Response.noContent().build();
    }

    // ------------------------------------------------------------------
    // Assets
    // ------------------------------------------------------------------

    @GET
    @Path("/{id}/assets")
    public List<Asset> assets(@PathParam("id") Long id) {
        requireMission(id);
        return Asset.list("missionId = ?1 order by createdAt", id);
    }

    @POST
    @Path("/{id}/assets")
    @Secured({Role.ADMIN, Role.RSSI, Role.AUDITOR})
    @Transactional
    public Response addAsset(@PathParam("id") Long id, Asset asset) {
        requireMission(id);
        if (asset == null || (isBlank(asset.hostname) && isBlank(asset.ip) && isBlank(asset.url))) {
            throw BusinessException.badRequest("Un actif doit avoir au moins un hostname, une IP ou une URL");
        }
        asset.id = null;
        asset.missionId = id;
        asset.createdAt = Instant.now();
        asset.persist();
        auditTrail.record(currentUser.email(), "ASSET_ADD", "Asset", String.valueOf(asset.id), null);
        return Response.status(201).entity(asset).build();
    }

    // ------------------------------------------------------------------
    // Aggregated mission views
    // ------------------------------------------------------------------

    @GET
    @Path("/{id}/scan-summary")
    public Map<String, Object> scanSummary(@PathParam("id") Long id) {
        requireMission(id);
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("missionId", id);
        summary.put("totalScans", ScanJob.count("missionId", id));
        Map<String, Long> byStatus = new LinkedHashMap<>();
        for (ScanJob.Status status : ScanJob.Status.values()) {
            byStatus.put(status.name(), ScanJob.count("missionId = ?1 and status = ?2", id, status));
        }
        summary.put("byStatus", byStatus);
        Map<String, Long> byTool = new LinkedHashMap<>();
        for (ScanJob.Tool tool : ScanJob.Tool.values()) {
            byTool.put(tool.name(), ScanJob.count("missionId = ?1 and tool = ?2", id, tool));
        }
        summary.put("byTool", byTool);
        Map<String, Long> findingsBySeverity = new LinkedHashMap<>();
        for (ScanFinding.Severity severity : ScanFinding.Severity.values()) {
            findingsBySeverity.put(severity.name(),
                    ScanFinding.count("missionId = ?1 and severity = ?2", id, severity));
        }
        summary.put("findingsBySeverity", findingsBySeverity);
        summary.put("totalFindings", ScanFinding.count("missionId", id));
        summary.put("totalAssets", Asset.count("missionId", id));
        summary.put("discoveredAssets", Asset.count("missionId = ?1 and discoveredByScan is not null", id));
        return summary;
    }

    @GET
    @Path("/{id}/findings")
    public List<ScanDtos.FindingView> findings(@PathParam("id") Long id) {
        requireMission(id);
        List<ScanFinding> findings = ScanFinding.list("missionId = ?1 order by severity, lastSeen desc", id);
        return findings.stream().map(finding -> {
            Asset asset = Asset.findById(finding.assetId);
            Risk risk = Risk.find("findingId", finding.id).firstResult();
            List<FindingControlMapping> mappings = FindingControlMapping.list("findingId", finding.id);
            List<String> controls = mappings.stream().map(m -> {
                Control control = Control.findById(m.controlId);
                return control == null ? null : control.framework + " " + control.reference;
            }).filter(c -> c != null).toList();
            return ScanDtos.FindingView.of(finding, asset, risk, controls);
        }).toList();
    }

    @GET
    @Path("/{id}/risks")
    public List<Map<String, Object>> risks(@PathParam("id") Long id) {
        requireMission(id);
        List<Risk> risks = Risk.list("missionId = ?1 order by priorityScore desc", id);
        List<Map<String, Object>> result = new ArrayList<>();
        for (Risk risk : risks) {
            ScanFinding finding = ScanFinding.findById(risk.findingId);
            Asset asset = Asset.findById(risk.assetId);
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("id", risk.id);
            entry.put("findingId", risk.findingId);
            entry.put("findingTitle", finding == null ? null : finding.title);
            entry.put("assetId", risk.assetId);
            entry.put("assetLabel", asset == null ? null
                    : asset.hostname != null ? asset.hostname : asset.ip != null ? asset.ip : asset.url);
            entry.put("likelihood", risk.likelihood);
            entry.put("impact", risk.impact);
            entry.put("riskScore", risk.riskScore);
            entry.put("riskLevel", risk.riskLevel.name());
            entry.put("priorityScore", risk.priorityScore);
            result.add(entry);
        }
        return result;
    }

    @GET
    @Path("/{id}/controls")
    public List<Map<String, Object>> controls(@PathParam("id") Long id) {
        requireMission(id);
        List<ScanFinding> findings = ScanFinding.list("missionId", id);
        Map<Long, Map<String, Object>> byControl = new LinkedHashMap<>();
        for (ScanFinding finding : findings) {
            List<FindingControlMapping> mappings = FindingControlMapping.list("findingId", finding.id);
            for (FindingControlMapping mapping : mappings) {
                Map<String, Object> entry = byControl.computeIfAbsent(mapping.controlId, controlId -> {
                    Control control = Control.findById(controlId);
                    Map<String, Object> map = new LinkedHashMap<>();
                    map.put("controlId", controlId);
                    map.put("framework", control == null ? null : control.framework.name());
                    map.put("reference", control == null ? null : control.reference);
                    map.put("title", control == null ? null : control.title);
                    map.put("complianceState", mapping.complianceState);
                    map.put("findingIds", new ArrayList<Long>());
                    return map;
                });
                @SuppressWarnings("unchecked")
                List<Long> ids = (List<Long>) entry.get("findingIds");
                ids.add(finding.id);
            }
        }
        return new ArrayList<>(byControl.values());
    }

    @GET
    @Path("/{id}/report")
    public Map<String, Object> report(@PathParam("id") Long id) {
        Mission mission = requireMission(id);
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("mission", mission);
        report.put("generatedAt", Instant.now());
        report.put("scanSummary", scanSummary(id));
        report.put("scope", scope(id));
        report.put("assets", assets(id));
        report.put("findings", findings(id));
        report.put("risks", risks(id));
        report.put("controls", controls(id));
        report.put("auditFindings", AuditFinding.list("missionId = ?1 order by createdAt", id));
        report.put("remediations", Remediation.list("missionId = ?1 order by createdAt", id));
        auditTrail.record(currentUser.email(), "REPORT_GENERATE", "Mission", String.valueOf(id), null);
        return report;
    }

    private Mission requireMission(Long id) {
        Mission mission = Mission.findById(id);
        if (mission == null) {
            throw BusinessException.notFound("Mission " + id + " introuvable");
        }
        return mission;
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
