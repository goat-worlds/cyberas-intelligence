package com.cyberas.api;

import com.cyberas.api.dto.ScanDtos;
import com.cyberas.common.BusinessException;
import com.cyberas.common.Role;
import com.cyberas.common.Secured;
import com.cyberas.domain.Asset;
import com.cyberas.domain.Risk;
import com.cyberas.domain.ScanFinding;
import com.cyberas.domain.ScanJob;
import com.cyberas.service.ScanComparisonService;
import com.cyberas.service.ScanEventBus;
import com.cyberas.service.ScanService;
import com.cyberas.service.ScanToolCatalog;
import com.cyberas.auth.AuthService;
import io.smallrye.mutiny.Multi;
import jakarta.inject.Inject;
import jakarta.validation.Valid;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestStreamElementType;

import java.util.List;

@Path("/api/scans")
@Produces(MediaType.APPLICATION_JSON)
public class ScanController {

    @Inject
    ScanService scanService;

    @Inject
    ScanToolCatalog catalog;

    @Inject
    ScanEventBus eventBus;

    @Inject
    ScanComparisonService comparisonService;

    @Inject
    AuthService authService;

    /** Catalog of tools, profiles and real integration availability. */
    @GET
    @Path("/tools")
    @Secured
    public List<ScanToolCatalog.ToolDescriptor> tools() {
        return catalog.catalog();
    }

    @POST
    @Secured({Role.ADMIN, Role.RSSI, Role.AUDITOR})
    public Response create(@Valid ScanDtos.CreateScanRequest request) {
        ScanJob scan = scanService.create(request.missionId, request.assetId, request.tool, request.profile);
        return Response.status(201).entity(view(scan)).build();
    }

    @GET
    @Secured
    public List<ScanDtos.ScanView> list(@QueryParam("missionId") Long missionId,
                                        @QueryParam("status") String status) {
        List<ScanJob> scans;
        if (missionId != null && status != null) {
            scans = ScanJob.list("missionId = ?1 and status = ?2 order by createdAt desc",
                    missionId, ScanJob.Status.valueOf(status.toUpperCase()));
        } else if (missionId != null) {
            scans = ScanJob.list("missionId = ?1 order by createdAt desc", missionId);
        } else if (status != null) {
            scans = ScanJob.list("status = ?1 order by createdAt desc", ScanJob.Status.valueOf(status.toUpperCase()));
        } else {
            scans = ScanJob.list("order by createdAt desc");
        }
        return scans.stream().map(this::view).toList();
    }

    @GET
    @Path("/{id}")
    @Secured
    public ScanDtos.ScanView get(@PathParam("id") Long id) {
        ScanJob scan = ScanJob.findById(id);
        if (scan == null) {
            throw BusinessException.notFound("Scan " + id + " introuvable");
        }
        return view(scan);
    }

    @GET
    @Path("/{id}/findings")
    @Secured
    public List<ScanDtos.FindingView> findings(@PathParam("id") Long id) {
        ScanJob scan = ScanJob.findById(id);
        if (scan == null) {
            throw BusinessException.notFound("Scan " + id + " introuvable");
        }
        List<ScanFinding> findings = ScanFinding.list("scanId = ?1 order by severity, title", id);
        return findings.stream().map(f -> {
            Asset asset = Asset.findById(f.assetId);
            Risk risk = Risk.find("findingId", f.id).firstResult();
            return ScanDtos.FindingView.of(f, asset, risk, List.of());
        }).toList();
    }

    @POST
    @Path("/{id}/cancel")
    @Secured({Role.ADMIN, Role.RSSI, Role.AUDITOR})
    public ScanDtos.ScanView cancel(@PathParam("id") Long id) {
        return view(scanService.cancel(id));
    }

    /** Compares two scans of the same perimeter (fingerprint diff). */
    @GET
    @Path("/{id}/compare/{previousId}")
    @Secured
    public ScanComparisonService.Comparison compare(@PathParam("id") Long id,
                                                    @PathParam("previousId") Long previousId) {
        ScanJob current = ScanJob.findById(id);
        ScanJob previous = ScanJob.findById(previousId);
        if (current == null || previous == null) {
            throw BusinessException.notFound("Scan introuvable");
        }
        return comparisonService.compare(previous, current);
    }

    /**
     * Live scan lifecycle events (SSE). Token accepted as query param because
     * EventSource cannot set Authorization headers.
     */
    @GET
    @Path("/stream")
    @Produces(MediaType.SERVER_SENT_EVENTS)
    @RestStreamElementType(MediaType.APPLICATION_JSON)
    public Multi<ScanEventBus.ScanEvent> stream(@QueryParam("token") String token) {
        try {
            String email = authService.validateToken(token == null ? "" : token);
            if (authService.findByEmail(email) == null) {
                throw new IllegalStateException();
            }
        } catch (Exception e) {
            throw new BusinessException(401, "UNAUTHENTICATED", "Token invalide pour le flux SSE");
        }
        return eventBus.stream();
    }

    private ScanDtos.ScanView view(ScanJob scan) {
        Asset asset = Asset.findById(scan.assetId);
        long count = ScanFinding.count("scanId", scan.id);
        return ScanDtos.ScanView.of(scan, asset, count);
    }
}
