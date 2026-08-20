package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "notifications")
public class Notification extends PanacheEntity {

    /**
     * SCAN_STARTED, SCAN_COMPLETED, CRITICAL_FINDING, NEW_ASSET, SCAN_FAILED,
     * REMEDIATION_ASSIGNED, REMEDIATION_OVERDUE, RETEST_READY, RISK_ESCALATED, REPORT_READY
     */
    @Column(nullable = false)
    public String type;

    @Column(name = "mission_id")
    public Long missionId;

    public String severity;

    @Column(nullable = false)
    public String title;

    @Column(length = 4000)
    public String message;

    @Column(name = "channels_sent")
    public String channelsSent;

    @Column(name = "is_read", nullable = false)
    public boolean read = false;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
