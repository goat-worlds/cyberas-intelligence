package com.cyberas.api;

import com.cyberas.api.dto.CallbackPayloads;
import com.cyberas.common.BusinessException;
import com.cyberas.security.HmacSigner;
import com.cyberas.service.ScanService;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Endpoints called by n8n workflows. Authentication is machine-to-machine:
 * every request carries an HMAC SHA-256 signature of "<timestamp>.<body>"
 * (header X-Cyberas-Signature) plus a timestamp (X-Cyberas-Timestamp) checked
 * against a 5 minute window and a replay cache.
 */
@Path("/api/n8n/scans/{scanId}")
@ApplicationScoped
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public class N8nCallbackController {

    private static final long MAX_SKEW_SECONDS = 300;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** signature -> expiry epoch seconds; prevents replay within the window. */
    private final Map<String, Long> seenSignatures = new ConcurrentHashMap<>();

    @Inject
    HmacSigner hmacSigner;

    @Inject
    ScanService scanService;

    @ConfigProperty(name = "cyberas.n8n.callback-secret")
    String callbackSecret;

    @POST
    @Path("/status")
    public Response status(@PathParam("scanId") Long scanId,
                           @HeaderParam("X-Cyberas-Timestamp") String timestamp,
                           @HeaderParam("X-Cyberas-Signature") String signature,
                           String body) {
        verify(timestamp, signature, body);
        CallbackPayloads.StatusUpdate update = parse(body, CallbackPayloads.StatusUpdate.class);
        scanService.applyStatus(scanId, update);
        return Response.ok(Map.of("ok", true)).build();
    }

    @POST
    @Path("/findings")
    public Response findings(@PathParam("scanId") Long scanId,
                             @HeaderParam("X-Cyberas-Timestamp") String timestamp,
                             @HeaderParam("X-Cyberas-Signature") String signature,
                             String body) {
        verify(timestamp, signature, body);
        CallbackPayloads.FindingsBatch batch = parse(body, CallbackPayloads.FindingsBatch.class);
        ScanService.IngestResult result = scanService.ingestFindings(scanId, batch);
        return Response.ok(Map.of(
                "ok", true,
                "created", result.created,
                "updated", result.updated,
                "newAssets", result.newAssets)).build();
    }

    @POST
    @Path("/complete")
    public Response complete(@PathParam("scanId") Long scanId,
                             @HeaderParam("X-Cyberas-Timestamp") String timestamp,
                             @HeaderParam("X-Cyberas-Signature") String signature,
                             String body) {
        verify(timestamp, signature, body);
        CallbackPayloads.Completion completion = parse(body, CallbackPayloads.Completion.class);
        scanService.complete(scanId, completion);
        return Response.ok(Map.of("ok", true)).build();
    }

    private void verify(String timestamp, String signature, String body) {
        if (callbackSecret == null || callbackSecret.isBlank()) {
            throw new BusinessException(503, "CALLBACK_SECRET_MISSING",
                    "CYBERAS_N8N_CALLBACK_SECRET non configuré côté serveur");
        }
        if (timestamp == null || signature == null) {
            throw new BusinessException(401, "SIGNATURE_REQUIRED",
                    "En-têtes X-Cyberas-Timestamp et X-Cyberas-Signature requis");
        }
        long ts;
        try {
            ts = Long.parseLong(timestamp.trim());
        } catch (NumberFormatException e) {
            throw new BusinessException(401, "INVALID_TIMESTAMP", "Timestamp invalide");
        }
        long now = System.currentTimeMillis() / 1000;
        if (Math.abs(now - ts) > MAX_SKEW_SECONDS) {
            throw new BusinessException(401, "TIMESTAMP_EXPIRED", "Timestamp hors de la fenêtre autorisée (5 min)");
        }
        if (!hmacSigner.verify(callbackSecret, timestamp + "." + (body == null ? "" : body), signature)) {
            throw new BusinessException(401, "INVALID_SIGNATURE", "Signature HMAC invalide");
        }
        purgeExpired(now);
        Long previous = seenSignatures.putIfAbsent(signature, now + MAX_SKEW_SECONDS);
        if (previous != null) {
            throw new BusinessException(401, "REPLAY_DETECTED", "Requête déjà traitée (anti-rejeu)");
        }
    }

    private void purgeExpired(long now) {
        seenSignatures.entrySet().removeIf(entry -> entry.getValue() < now);
    }

    private <T> T parse(String body, Class<T> type) {
        try {
            return MAPPER.readValue(body == null || body.isBlank() ? "{}" : body, type);
        } catch (Exception e) {
            throw BusinessException.badRequest("Corps JSON invalide: " + e.getMessage());
        }
    }
}
