package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

import java.time.Instant;

/** Immutable audit-trail record of a user or system action. */
@Entity
@Table(name = "audit_events")
public class AuditEvent extends PanacheEntity {

    @Column(nullable = false)
    public String actor;

    @Column(nullable = false)
    public String action;

    @Column(name = "target_type")
    public String targetType;

    @Column(name = "target_id")
    public String targetId;

    @Column(length = 4000)
    public String details;

    public String ip;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
