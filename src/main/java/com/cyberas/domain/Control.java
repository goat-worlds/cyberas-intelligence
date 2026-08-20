package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

@Entity
@Table(name = "controls", uniqueConstraints = @UniqueConstraint(columnNames = {"framework", "reference"}))
public class Control extends PanacheEntity {

    public enum Framework {
        ISO27001, ISO27002, ISO27005, ISO27701, NIST_CSF
    }

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Framework framework;

    @Column(nullable = false)
    public String reference;

    @Column(nullable = false)
    public String title;

    @Column(length = 2000)
    public String description;
}
