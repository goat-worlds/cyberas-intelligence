package com.cyberas.api;

import com.cyberas.common.BusinessException;
import com.cyberas.common.Role;
import com.cyberas.common.Secured;
import com.cyberas.domain.Remediation;
import com.cyberas.domain.ScanFinding;
import com.cyberas.security.CurrentUser;
import com.cyberas.service.AuditTrailService;
import com.cyberas.service.NotificationService;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.time.Instant;
import java.util.List;

@Path("/api/remediations")
@Produces(MediaType.APPLICATION_JSON)
@Secured
public class RemediationController {

    @Inject
    CurrentUser currentUser;

    @Inject
    AuditTrailService auditTrail;

    @Inject
    NotificationService notificationService;

    @GET
    public List<Remediation> list(@QueryParam("missionId") Long missionId,
                                  @QueryParam("status") String status) {
        if (missionId != null && status != null) {
            return Remediation.list("missionId = ?1 and status = ?2 order by createdAt desc",
                    missionId, Remediation.Status.valueOf(status.toUpperCase()));
        }
        if (missionId != null) {
            return Remediation.list("missionId = ?1 order by createdAt desc", missionId);
        }
        return Remediation.list("order by createdAt desc");
    }

    @POST
    @Secured({Role.ADMIN, Role.RSSI, Role.AUDITOR, Role.AUDITEE})
    @Transactional
    public Response create(Remediation remediation) {
        if (remediation == null || remediation.findingId == null) {
            throw BusinessException.badRequest("findingId est obligatoire");
        }
        ScanFinding finding = ScanFinding.findById(remediation.findingId);
        if (finding == null) {
            throw BusinessException.notFound("Constatation " + remediation.findingId + " introuvable");
        }
        remediation.id = null;
        remediation.missionId = finding.missionId;
        remediation.createdAt = Instant.now();
        if (remediation.status == null) {
            remediation.status = remediation.owner != null ? Remediation.Status.ASSIGNED : Remediation.Status.OPEN;
        }
        remediation.persist();
        auditTrail.record(currentUser.email(), "REMEDIATION_CREATE", "Remediation",
                String.valueOf(remediation.id), remediation.action);
        if (remediation.owner != null) {
            notificationService.notify("REMEDIATION_ASSIGNED", remediation.missionId, "INFO",
                    "Remédiation assignée à " + remediation.owner,
                    finding.title + (remediation.dueDate != null ? " — échéance " + remediation.dueDate : ""));
        }
        return Response.status(201).entity(remediation).build();
    }

    @PUT
    @Path("/{id}")
    @Secured({Role.ADMIN, Role.RSSI, Role.AUDITOR, Role.AUDITEE})
    @Transactional
    public Remediation update(@PathParam("id") Long id, Remediation payload) {
        Remediation remediation = Remediation.findById(id);
        if (remediation == null) {
            throw BusinessException.notFound("Remédiation " + id + " introuvable");
        }
        if (payload.owner != null) remediation.owner = payload.owner;
        if (payload.action != null) remediation.action = payload.action;
        if (payload.priority != null) remediation.priority = payload.priority;
        if (payload.dueDate != null) remediation.dueDate = payload.dueDate;
        if (payload.evidence != null) remediation.evidence = payload.evidence;
        if (payload.comment != null) remediation.comment = payload.comment;
        if (payload.status != null && payload.status != remediation.status) {
            remediation.status = payload.status;
            if (payload.status == Remediation.Status.RESOLVED) {
                remediation.completedAt = Instant.now();
                markFindingRemediated(remediation);
            }
            if (payload.status == Remediation.Status.READY_FOR_RETEST) {
                notificationService.notify("RETEST_READY", remediation.missionId, "INFO",
                        "Remédiation prête pour re-test", "Remédiation #" + remediation.id);
                markFindingRetestPending(remediation);
            }
        }
        auditTrail.record(currentUser.email(), "REMEDIATION_UPDATE", "Remediation",
                String.valueOf(id), String.valueOf(remediation.status));
        return remediation;
    }

    private void markFindingRemediated(Remediation remediation) {
        ScanFinding finding = ScanFinding.findById(remediation.findingId);
        if (finding != null) {
            finding.status = ScanFinding.Status.REMEDIATED;
        }
    }

    private void markFindingRetestPending(Remediation remediation) {
        ScanFinding finding = ScanFinding.findById(remediation.findingId);
        if (finding != null) {
            finding.status = ScanFinding.Status.RETEST_PENDING;
        }
    }
}
