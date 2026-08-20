package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;

/**
 * Database-stored rule mapping findings to compliance controls.
 * Editable at runtime — the mapping is data, not code.
 */
@Entity
@Table(name = "mapping_rules")
public class MappingRule extends PanacheEntity {

    public enum MatchType {
        CWE, CVE, KEYWORD, SOURCE, SEVERITY
    }

    @Enumerated(EnumType.STRING)
    @Column(name = "match_type", nullable = false)
    public MatchType matchType;

    @Column(name = "match_value", nullable = false)
    public String matchValue;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Control.Framework framework;

    @Column(name = "control_reference", nullable = false)
    public String controlReference;

    @Column(length = 1000)
    public String rationale;
}
