package com.cyberas.service;

import com.cyberas.security.HmacSigner;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Dispatches scan executions to n8n webhooks. n8n orchestrates the security
 * tools and calls back into Quarkus, which remains the source of truth.
 */
@ApplicationScoped
public class N8nClient {

    private static final Logger LOG = Logger.getLogger(N8nClient.class);
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @ConfigProperty(name = "cyberas.n8n.base-url")
    Optional<String> baseUrl;

    @ConfigProperty(name = "cyberas.n8n.api-key")
    Optional<String> apiKey;

    @ConfigProperty(name = "cyberas.n8n.callback-secret")
    String callbackSecret;

    @ConfigProperty(name = "cyberas.public-url", defaultValue = "http://localhost:8080")
    String publicUrl;

    @Inject
    HmacSigner hmacSigner;

    public boolean isConfigured() {
        return baseUrl.filter(url -> !url.isBlank()).isPresent();
    }

    /**
     * @return the n8n execution id when returned by the workflow, otherwise empty.
     */
    public Optional<String> triggerScan(Long scanId, Long missionId, String tool, String profile, String target,
                                       Map<String, Object> assetContext) {
        if (!isConfigured()) {
            throw new IllegalStateException("N8N_BASE_URL non configuré");
        }
        String webhook = baseUrl.get().replaceAll("/+$", "") + "/webhook/cyberas-" + tool.toLowerCase() + "-scan";

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("scanId", scanId);
        payload.put("missionId", missionId);
        payload.put("tool", tool);
        payload.put("profile", profile);
        payload.put("target", target);
        payload.put("asset", assetContext);
        payload.put("callbackBaseUrl", publicUrl.replaceAll("/+$", "") + "/api/n8n/scans/" + scanId);
        payload.put("issuedAt", System.currentTimeMillis());

        try {
            String body = MAPPER.writeValueAsString(payload);
            String timestamp = String.valueOf(System.currentTimeMillis() / 1000);
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(webhook))
                    .header("Content-Type", "application/json")
                    .header("X-Cyberas-Timestamp", timestamp)
                    .header("X-Cyberas-Signature", hmacSigner.signature(callbackSecret, timestamp + "." + body))
                    .timeout(Duration.ofSeconds(20))
                    .POST(HttpRequest.BodyPublishers.ofString(body));
            apiKey.filter(key -> !key.isBlank()).ifPresent(key -> builder.header("X-N8N-API-KEY", key));

            HttpResponse<String> response = HTTP.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() >= 300) {
                throw new IllegalStateException("n8n a répondu " + response.statusCode() + ": " + response.body());
            }
            return extractExecutionId(response.body());
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Appel n8n impossible: " + e.getMessage(), e);
        }
    }

    private Optional<String> extractExecutionId(String body) {
        if (body == null || body.isBlank()) {
            return Optional.empty();
        }
        try {
            var node = MAPPER.readTree(body);
            for (String field : new String[]{"executionId", "execution_id", "id"}) {
                if (node.hasNonNull(field)) {
                    return Optional.of(node.get(field).asText());
                }
            }
        } catch (Exception e) {
            LOG.debugf("n8n response is not JSON: %s", e.getMessage());
        }
        return Optional.empty();
    }
}
