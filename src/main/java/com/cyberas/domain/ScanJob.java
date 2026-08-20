package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "scan_jobs")
public class ScanJob extends PanacheEntity {

    public enum Tool {
        NMAP, NESSUS, WAZUH, ZAP
    }

    public enum Status {
        QUEUED, DISPATCHED, RUNNING, COMPLETED, FAILED, CANCELLED, INTEGRATION_UNAVAILABLE
    }

    @Column(name = "mission_id", nullable = false)
    public Long missionId;

    @Column(name = "asset_id", nullable = false)
    public Long assetId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Tool tool;

    @Column(nullable = false)
    public String profile;

    @Column(nullable = false)
    public String target;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Status status = Status.QUEUED;

    @Column(nullable = false)
    public int progress = 0;

    @Column(name = "started_at")
    public Instant startedAt;

    @Column(name = "completed_at")
    public Instant completedAt;

    @Column(length = 2000)
    public String error;

    @Column(name = "external_execution_id")
    public String externalExecutionId;

    @Column(name = "created_by")
    public Long createdBy;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
