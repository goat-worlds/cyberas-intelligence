package com.cyberas.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

import java.time.Instant;
import java.time.LocalDate;

@Entity
@Table(name = "subscriptions")
public class Subscription extends PanacheEntity {

    @Column(name = "organization_id")
    public Long organizationId;

    @Column(nullable = false)
    public String plan;

    @Column(nullable = false)
    public String status = "active";

    public String amount;

    public String cycle;

    @Column(name = "expires_at")
    public LocalDate expiresAt;

    @Column(name = "next_billing")
    public LocalDate nextBilling;

    @Column(name = "created_at")
    public Instant createdAt = Instant.now();
}
