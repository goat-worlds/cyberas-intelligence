package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;

@Entity
@Table(name = "risks")
public class Risk extends PanacheEntity {

    public enum Level {
        CRITICAL, HIGH, MEDIUM, LOW, INFO
    }

    @Column(name = "finding_id", nullable = false)
    public Long findingId;

    @Column(name = "asset_id", nullable = false)
    public Long assetId;

    @Column(name = "mission_id", nullable = false)
    public Long missionId;

    /** 1-5 */
    @Column(nullable = false)
    public int likelihood;

    /** 1-5 */
    @Column(nullable = false)
    public int impact;

    @Column(name = "risk_score", nullable = false)
    public double riskScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_level", nullable = false)
    public Level riskLevel;

    @Column(name = "priority_score", nullable = false)
    public double priorityScore;
}
