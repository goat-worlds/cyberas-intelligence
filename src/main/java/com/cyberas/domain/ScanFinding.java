package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "scan_findings")
public class ScanFinding extends PanacheEntity {

    public enum Severity {
        CRITICAL, HIGH, MEDIUM, LOW, INFO
    }

    public enum Status {
        OPEN, CONFIRMED, FALSE_POSITIVE, ACCEPTED_RISK, REMEDIATED, RETEST_PENDING, RESOLVED
    }

    @Column(name = "scan_id", nullable = false)
    public Long scanId;

    @Column(name = "asset_id", nullable = false)
    public Long assetId;

    @Column(name = "mission_id", nullable = false)
    public Long missionId;

    @Column(nullable = false)
    public String title;

    @Column(length = 8000)
    public String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Severity severity = Severity.INFO;

    @Column(name = "cvss_score")
    public Double cvssScore;

    @Column(name = "cvss_vector")
    public String cvssVector;

    public String cve;

    public String cwe;

    @Column(name = "epss_score")
    public Double epssScore;

    @Column(nullable = false)
    public boolean kev = false;

    @Column(length = 8000)
    public String evidence;

    @Column(length = 4000)
    public String remediation;

    /** Originating tool / feed (NMAP, NESSUS, WAZUH, ZAP, ...). */
    @Column(nullable = false)
    public String source;

    public Integer port;

    public String protocol;

    @Column(name = "plugin_id")
    public String pluginId;

    /** Deterministic identity used for cross-scan comparison. */
    @Column(nullable = false)
    public String fingerprint;

    @Column(name = "first_seen")
    public Instant firstSeen = Instant.now();

    @Column(name = "last_seen")
    public Instant lastSeen = Instant.now();

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Status status = Status.OPEN;
}
