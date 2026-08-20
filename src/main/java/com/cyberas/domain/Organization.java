package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "organizations")
public class Organization extends PanacheEntity {

    @Column(nullable = false)
    public String name;

    public String sector;

    public String country;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
