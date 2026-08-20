package com.cyberas.service;

import com.cyberas.domain.Asset;
import com.cyberas.domain.Risk;
import com.cyberas.domain.ScanFinding;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.transaction.Transactional;

/**
 * Computes likelihood / impact / risk score / risk level and a priority score
 * combining CVSS, EPSS, KEV status and asset criticality.
 */
@ApplicationScoped
public class RiskEngine {

    public int likelihood(ScanFinding finding) {
        double base = finding.cvssScore != null ? Math.min(5, Math.max(1, Math.ceil(finding.cvssScore / 2))) : severityOrdinalToScale(finding.severity);
        if (finding.kev) {
            base = Math.min(5, base + 1);
        }
        if (finding.epssScore != null && finding.epssScore >= 0.5) {
            base = Math.min(5, base + 1);
        }
        return (int) base;
    }

    public int impact(ScanFinding finding, Asset asset) {
        int criticality = asset != null ? Math.min(5, Math.max(1, asset.criticality)) : 3;
        int severityScale = severityOrdinalToScale(finding.severity);
        return Math.min(5, Math.max(1, Math.round((criticality + severityScale) / 2.0f)));
    }

    public double riskScore(int likelihood, int impact) {
        return likelihood * impact;
    }

    public Risk.Level riskLevel(double riskScore) {
        if (riskScore >= 20) return Risk.Level.CRITICAL;
        if (riskScore >= 12) return Risk.Level.HIGH;
        if (riskScore >= 6) return Risk.Level.MEDIUM;
        if (riskScore >= 3) return Risk.Level.LOW;
        return Risk.Level.INFO;
    }

    /**
     * PriorityScore = CVSS + exploitability(EPSS/KEV) + asset criticality + business impact.
     * Normalized to 0-100.
     */
    public double priorityScore(ScanFinding finding, Asset asset) {
        double cvss = finding.cvssScore != null ? finding.cvssScore : severityOrdinalToScale(finding.severity) * 2.0;
        double epss = finding.epssScore != null ? finding.epssScore : 0.0;
        double kevBoost = finding.kev ? 1.0 : 0.0;
        double criticality = asset != null ? asset.criticality : 3;
        double score = (cvss / 10.0) * 40 + epss * 20 + kevBoost * 15 + (criticality / 5.0) * 25;
        return Math.round(score * 10.0) / 10.0;
    }

    @Transactional
    public Risk evaluate(ScanFinding finding) {
        Asset asset = Asset.findById(finding.assetId);
        int likelihood = likelihood(finding);
        int impact = impact(finding, asset);
        double score = riskScore(likelihood, impact);

        Risk risk = Risk.find("findingId", finding.id).firstResult();
        if (risk == null) {
            risk = new Risk();
            risk.findingId = finding.id;
        }
        risk.assetId = finding.assetId;
        risk.missionId = finding.missionId;
        risk.likelihood = likelihood;
        risk.impact = impact;
        risk.riskScore = score;
        risk.riskLevel = riskLevel(score);
        risk.priorityScore = priorityScore(finding, asset);
        risk.persist();
        return risk;
    }

    public ScanFinding.Severity severityFromCvss(Double cvss) {
        if (cvss == null) return ScanFinding.Severity.INFO;
        if (cvss >= 9.0) return ScanFinding.Severity.CRITICAL;
        if (cvss >= 7.0) return ScanFinding.Severity.HIGH;
        if (cvss >= 4.0) return ScanFinding.Severity.MEDIUM;
        if (cvss > 0.0) return ScanFinding.Severity.LOW;
        return ScanFinding.Severity.INFO;
    }

    private int severityOrdinalToScale(ScanFinding.Severity severity) {
        return switch (severity) {
            case CRITICAL -> 5;
            case HIGH -> 4;
            case MEDIUM -> 3;
            case LOW -> 2;
            case INFO -> 1;
        };
    }
}
