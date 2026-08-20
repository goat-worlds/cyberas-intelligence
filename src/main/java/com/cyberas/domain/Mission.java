package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;

import java.time.Instant;
import java.time.LocalDate;

@Entity
@Table(name = "missions")
public class Mission extends PanacheEntity {

    public enum Status {
        DRAFT, PLANNED, IN_PROGRESS, ANALYSIS, VALIDATION, REPORTING, COMPLETED, CLOSED
    }

    @Column(name = "organization_id")
    public Long organizationId;

    @Column(nullable = false)
    public String name;

    @Column(length = 4000)
    public String description;

    @Column(name = "audit_type")
    public String auditType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Status status = Status.DRAFT;

    @Column(name = "start_date")
    public LocalDate startDate;

    @Column(name = "end_date")
    public LocalDate endDate;

    @Column(name = "created_by")
    public Long createdBy;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
