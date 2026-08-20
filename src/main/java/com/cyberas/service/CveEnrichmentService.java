package com.cyberas.service;

import com.cyberas.domain.ScanFinding;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.enterprise.context.ApplicationScoped;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Enriches findings that carry a CVE with NVD CVSS data, the EPSS
 * exploitability probability and CISA KEV membership. Enrichment is
 * best-effort: when the feeds are unreachable or disabled the finding keeps
 * its tool-reported values.
 */
@ApplicationScoped
public class CveEnrichmentService {

    private static final Logger LOG = Logger.getLogger(CveEnrichmentService.class);
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final Map<String, Enrichment> cache = new ConcurrentHashMap<>();

    @ConfigProperty(name = "cyberas.enrichment.enabled", defaultValue = "false")
    boolean enabled;

    @ConfigProperty(name = "cyberas.enrichment.nvd-api-key")
    Optional<String> nvdApiKey;

    public void enrich(ScanFinding finding) {
        if (!enabled || finding.cve == null) {
            return;
        }
        Enrichment enrichment = cache.computeIfAbsent(finding.cve, this::lookup);
        if (enrichment.cvssScore != null && finding.cvssScore == null) {
            finding.cvssScore = enrichment.cvssScore;
        }
        if (enrichment.cvssVector != null && finding.cvssVector == null) {
            finding.cvssVector = enrichment.cvssVector;
        }
        if (enrichment.epssScore != null) {
            finding.epssScore = enrichment.epssScore;
        }
        finding.kev = finding.kev || enrichment.kev;
    }

    private Enrichment lookup(String cve) {
        Enrichment enrichment = new Enrichment();
        try {
            HttpRequest.Builder nvd = HttpRequest.newBuilder(
                            URI.create("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cve))
                    .timeout(Duration.ofSeconds(10)).GET();
            nvdApiKey.filter(k -> !k.isBlank()).ifPresent(key -> nvd.header("apiKey", key));
            HttpResponse<String> nvdResponse = HTTP.send(nvd.build(), HttpResponse.BodyHandlers.ofString());
            if (nvdResponse.statusCode() == 200) {
                JsonNode metrics = MAPPER.readTree(nvdResponse.body())
                        .path("vulnerabilities").path(0).path("cve").path("metrics");
                for (String version : new String[]{"cvssMetricV31", "cvssMetricV30", "cvssMetricV2"}) {
                    JsonNode data = metrics.path(version).path(0).path("cvssData");
                    if (!data.isMissingNode()) {
                        enrichment.cvssScore = data.path("baseScore").asDouble();
                        enrichment.cvssVector = data.path("vectorString").asText(null);
                        break;
                    }
                }
            }
        } catch (Exception e) {
            LOG.debugf("NVD enrichment failed for %s: %s", cve, e.getMessage());
        }
        try {
            HttpResponse<String> epssResponse = HTTP.send(
                    HttpRequest.newBuilder(URI.create("https://api.first.org/data/v1/epss?cve=" + cve))
                            .timeout(Duration.ofSeconds(10)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            if (epssResponse.statusCode() == 200) {
                JsonNode data = MAPPER.readTree(epssResponse.body()).path("data").path(0);
                if (data.has("epss")) {
                    enrichment.epssScore = data.path("epss").asDouble();
                }
            }
        } catch (Exception e) {
            LOG.debugf("EPSS enrichment failed for %s: %s", cve, e.getMessage());
        }
        try {
            HttpResponse<String> kevResponse = HTTP.send(
                    HttpRequest.newBuilder(URI.create(
                                    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"))
                            .timeout(Duration.ofSeconds(15)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            if (kevResponse.statusCode() == 200) {
                enrichment.kev = kevResponse.body().contains("\"" + cve + "\"");
            }
        } catch (Exception e) {
            LOG.debugf("KEV lookup failed for %s: %s", cve, e.getMessage());
        }
        return enrichment;
    }

    private static class Enrichment {
        Double cvssScore;
        String cvssVector;
        Double epssScore;
        boolean kev;
    }
}
