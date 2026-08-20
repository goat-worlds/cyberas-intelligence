package com.cyberas.api.dto;

import com.cyberas.domain.Asset;
import com.cyberas.domain.Risk;
import com.cyberas.domain.ScanFinding;
import com.cyberas.domain.ScanJob;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.time.Instant;
import java.util.List;

public final class ScanDtos {

    private ScanDtos() {
    }

    /** Body of POST /api/scans. The target is never taken from the client. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class CreateScanRequest {
        @NotNull
        public Long missionId;
        @NotNull
        public Long assetId;
        @NotBlank
        public String tool;
        @NotBlank
        public String profile;
    }

    public static class ScanView {
        public Long id;
        public Long missionId;
        public Long assetId;
        public String tool;
        public String profile;
        public String target;
        public String status;
        public int progress;
        public Instant createdAt;
        public Instant startedAt;
        public Instant completedAt;
        public String error;
        public String externalExecutionId;
        public long findingsCount;
        public String assetLabel;
        public Long durationSeconds;

        public static ScanView of(ScanJob scan, Asset asset, long findingsCount) {
            ScanView view = new ScanView();
            view.id = scan.id;
            view.missionId = scan.missionId;
            view.assetId = scan.assetId;
            view.tool = scan.tool.name();
            view.profile = scan.profile;
            view.target = scan.target;
            view.status = scan.status.name();
            view.progress = scan.progress;
            view.createdAt = scan.createdAt;
            view.startedAt = scan.startedAt;
            view.completedAt = scan.completedAt;
            view.error = scan.error;
            view.externalExecutionId = scan.externalExecutionId;
            view.findingsCount = findingsCount;
            view.assetLabel = asset == null ? null
                    : asset.hostname != null ? asset.hostname : asset.ip != null ? asset.ip : asset.url;
            if (scan.startedAt != null) {
                Instant end = scan.completedAt != null ? scan.completedAt : Instant.now();
                view.durationSeconds = end.getEpochSecond() - scan.startedAt.getEpochSecond();
            }
            return view;
        }
    }

    public static class FindingView {
        public Long id;
        public Long scanId;
        public Long missionId;
        public Long assetId;
        public String assetLabel;
        public String title;
        public String description;
        public String severity;
        public Double cvssScore;
        public String cvssVector;
        public String cve;
        public String cwe;
        public Double epssScore;
        public boolean kev;
        public String evidence;
        public String remediation;
        public String source;
        public Integer port;
        public String protocol;
        public String status;
        public Instant firstSeen;
        public Instant lastSeen;
        public Double riskScore;
        public String riskLevel;
        public Double priorityScore;
        public List<String> controls;

        public static FindingView of(ScanFinding finding, Asset asset, Risk risk, List<String> controls) {
            FindingView view = new FindingView();
            view.id = finding.id;
            view.scanId = finding.scanId;
            view.missionId = finding.missionId;
            view.assetId = finding.assetId;
            view.assetLabel = asset == null ? null
                    : asset.hostname != null ? asset.hostname : asset.ip != null ? asset.ip : asset.url;
            view.title = finding.title;
            view.description = finding.description;
            view.severity = finding.severity.name();
            view.cvssScore = finding.cvssScore;
            view.cvssVector = finding.cvssVector;
            view.cve = finding.cve;
            view.cwe = finding.cwe;
            view.epssScore = finding.epssScore;
            view.kev = finding.kev;
            view.evidence = finding.evidence;
            view.remediation = finding.remediation;
            view.source = finding.source;
            view.port = finding.port;
            view.protocol = finding.protocol;
            view.status = finding.status.name();
            view.firstSeen = finding.firstSeen;
            view.lastSeen = finding.lastSeen;
            if (risk != null) {
                view.riskScore = risk.riskScore;
                view.riskLevel = risk.riskLevel.name();
                view.priorityScore = risk.priorityScore;
            }
            view.controls = controls;
            return view;
        }
    }
}
