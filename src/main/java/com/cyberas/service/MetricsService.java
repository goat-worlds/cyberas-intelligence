package com.cyberas.service;

import com.cyberas.domain.Asset;
import com.cyberas.domain.Remediation;
import com.cyberas.domain.Risk;
import com.cyberas.domain.ScanFinding;
import com.cyberas.domain.ScanJob;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;

import java.time.Duration;
import java.time.LocalDate;

/**
 * Exposes the cyberas_* Prometheus metrics consumed by the Grafana dashboards.
 */
@ApplicationScoped
public class MetricsService {

    @Inject
    MeterRegistry registry;

    private Timer scanDuration;

    void onStart(@Observes StartupEvent event) {
        registry.gauge("cyberas_scans_total", this, s -> safeCount(ScanJob::count));
        registry.gauge("cyberas_scans_failed", this, s -> safeCount(() -> ScanJob.count("status", ScanJob.Status.FAILED)));
        registry.gauge("cyberas_findings_total", this, s -> safeCount(ScanFinding::count));
        registry.gauge("cyberas_findings_critical", this,
                s -> safeCount(() -> ScanFinding.count("severity", ScanFinding.Severity.CRITICAL)));
        registry.gauge("cyberas_findings_high", this,
                s -> safeCount(() -> ScanFinding.count("severity", ScanFinding.Severity.HIGH)));
        registry.gauge("cyberas_assets_total", this, s -> safeCount(Asset::count));
        registry.gauge("cyberas_assets_unauthorized", this, s -> safeCount(() -> Asset.count("authorized", false)));
        registry.gauge("cyberas_risk_score", this, s -> averageRiskScore());
        registry.gauge("cyberas_remediations_open", this,
                s -> safeCount(() -> Remediation.count("status <> ?1", Remediation.Status.RESOLVED)));
        registry.gauge("cyberas_remediations_overdue", this,
                s -> safeCount(() -> Remediation.count("status <> ?1 and dueDate < ?2",
                        Remediation.Status.RESOLVED, LocalDate.now())));
        scanDuration = Timer.builder("cyberas_scan_duration").register(registry);
    }

    public void recordScanDuration(Duration duration) {
        if (scanDuration != null) {
            scanDuration.record(duration);
        }
    }

    @Transactional
    double averageRiskScore() {
        try {
            Object result = Risk.getEntityManager()
                    .createQuery("SELECT COALESCE(AVG(r.riskScore), 0) FROM Risk r").getSingleResult();
            return result instanceof Number number ? number.doubleValue() : 0;
        } catch (Exception e) {
            return 0;
        }
    }

    @Transactional
    double safeCount(java.util.function.LongSupplier supplier) {
        try {
            return supplier.getAsLong();
        } catch (Exception e) {
            return 0;
        }
    }
}
