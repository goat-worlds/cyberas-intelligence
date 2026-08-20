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
@Table(name = "remediations")
public class Remediation extends PanacheEntity {

    public enum Status {
        OPEN, ASSIGNED, IN_PROGRESS, READY_FOR_RETEST, RETEST, STILL_VULNERABLE, RESOLVED
    }

    @Column(name = "finding_id", nullable = false)
    public Long findingId;

    @Column(name = "mission_id")
    public Long missionId;

    public String owner;

    @Column(length = 4000)
    public String action;

    public String priority;

    @Column(name = "due_date")
    public LocalDate dueDate;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Status status = Status.OPEN;

    @Column(length = 8000)
    public String evidence;

    @Column(length = 4000)
    public String comment;

    @Column(name = "completed_at")
    public Instant completedAt;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
