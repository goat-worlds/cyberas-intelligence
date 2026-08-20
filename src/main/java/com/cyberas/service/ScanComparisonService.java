package com.cyberas.service;

import com.cyberas.domain.ScanFinding;
import com.cyberas.domain.ScanJob;
import jakarta.enterprise.context.ApplicationScoped;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Compares two scans of the same perimeter using finding fingerprints and
 * classifies each finding as NEW / PERSISTENT / RESOLVED / CHANGED.
 */
@ApplicationScoped
public class ScanComparisonService {

    public Comparison compare(ScanJob previous, ScanJob current) {
        List<ScanFinding> previousFindings = ScanFinding.list("scanId", previous.id);
        List<ScanFinding> currentFindings = ScanFinding.list("scanId", current.id);

        Map<String, ScanFinding> previousByFingerprint = new HashMap<>();
        for (ScanFinding finding : previousFindings) {
            previousByFingerprint.put(finding.fingerprint, finding);
        }
        Set<String> currentFingerprints = new HashSet<>();

        Comparison comparison = new Comparison();
        comparison.previousScanId = previous.id;
        comparison.currentScanId = current.id;
        comparison.previousTotal = previousFindings.size();
        comparison.currentTotal = currentFindings.size();

        for (ScanFinding finding : currentFindings) {
            currentFingerprints.add(finding.fingerprint);
            ScanFinding before = previousByFingerprint.get(finding.fingerprint);
            if (before == null) {
                comparison.newFindings.add(entry(finding, "NEW"));
            } else if (before.severity != finding.severity
                    || !java.util.Objects.equals(before.cvssScore, finding.cvssScore)) {
                comparison.changed.add(entry(finding, "CHANGED"));
            } else {
                comparison.persistent.add(entry(finding, "PERSISTENT"));
            }
        }
        for (ScanFinding finding : previousFindings) {
            if (!currentFingerprints.contains(finding.fingerprint)) {
                comparison.resolved.add(entry(finding, "RESOLVED"));
            }
        }

        int resolvedCount = comparison.resolved.size();
        int newCount = comparison.newFindings.size();
        comparison.netImprovement = resolvedCount - newCount;
        int denominator = Math.max(1, comparison.previousTotal);
        comparison.improvementScore = Math.round(((resolvedCount - newCount) * 100.0 / denominator) * 10.0) / 10.0;
        return comparison;
    }

    private FindingEntry entry(ScanFinding finding, String state) {
        FindingEntry e = new FindingEntry();
        e.findingId = finding.id;
        e.title = finding.title;
        e.severity = finding.severity.name();
        e.cve = finding.cve;
        e.state = state;
        return e;
    }

    public static class Comparison {
        public Long previousScanId;
        public Long currentScanId;
        public int previousTotal;
        public int currentTotal;
        public List<FindingEntry> newFindings = new java.util.ArrayList<>();
        public List<FindingEntry> persistent = new java.util.ArrayList<>();
        public List<FindingEntry> resolved = new java.util.ArrayList<>();
        public List<FindingEntry> changed = new java.util.ArrayList<>();
        public int netImprovement;
        public double improvementScore;
    }

    public static class FindingEntry {
        public Long findingId;
        public String title;
        public String severity;
        public String cve;
        public String state;
    }
}
