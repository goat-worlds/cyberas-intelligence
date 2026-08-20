package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "finding_control_mappings")
public class FindingControlMapping extends PanacheEntity {

    @Column(name = "finding_id", nullable = false)
    public Long findingId;

    @Column(name = "control_id", nullable = false)
    public Long controlId;

    @Column(length = 1000)
    public String rationale;

    /** COMPLIANT, NON_COMPLIANT, PARTIAL, NOT_ASSESSED */
    @Column(name = "compliance_state", nullable = false)
    public String complianceState = "NON_COMPLIANT";

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
