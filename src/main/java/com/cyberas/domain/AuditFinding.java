package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * A "constat" — an auditor-validated finding tied to a compliance control.
 */
@Entity
@Table(name = "audit_findings")
public class AuditFinding extends PanacheEntity {

    public enum Status {
        DRAFT, CONFIRMED, REJECTED, RISK_ACCEPTED, VALIDATED
    }

    @Column(name = "mission_id", nullable = false)
    public Long missionId;

    @Column(name = "finding_id")
    public Long findingId;

    @Column(name = "control_id")
    public Long controlId;

    public String type;

    @Column(nullable = false)
    public String title;

    @Column(length = 8000)
    public String description;

    @Column(length = 8000)
    public String evidence;

    public String severity;

    @Column(length = 4000)
    public String recommendation;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Status status = Status.DRAFT;

    @Column(name = "validated_by")
    public Long validatedBy;

    @Column(name = "validated_at")
    public Instant validatedAt;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
