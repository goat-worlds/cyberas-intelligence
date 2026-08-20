package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * A target explicitly authorized within a mission's audit perimeter.
 * Every scan target must match one of these entries.
 */
@Entity
@Table(name = "mission_scope")
public class ScopeEntry extends PanacheEntity {

    public enum Kind {
        IP, CIDR, HOSTNAME, DOMAIN, URL
    }

    @Column(name = "mission_id", nullable = false)
    public Long missionId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Kind kind;

    @Column(nullable = false)
    public String value;

    @Column(nullable = false)
    public boolean authorized = true;

    public String note;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
