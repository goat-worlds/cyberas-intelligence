package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "assets")
public class Asset extends PanacheEntity {

    public enum Type {
        SERVER, WORKSTATION, NETWORK, APPLICATION, API, DATABASE, CONTAINER, CLOUD, DOMAIN, URL
    }

    @Column(name = "mission_id", nullable = false)
    public Long missionId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    public Type type = Type.SERVER;

    public String hostname;

    public String ip;

    public String url;

    @Column(name = "operating_system")
    public String operatingSystem;

    public String environment;

    /** 1 (lowest) to 5 (highest business criticality). */
    @Column(nullable = false)
    public int criticality = 3;

    public String owner;

    @Column(name = "discovered_by_scan")
    public Long discoveredByScan;

    @Column(nullable = false)
    public boolean authorized = true;

    @Column(name = "last_scan_at")
    public Instant lastScanAt;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
