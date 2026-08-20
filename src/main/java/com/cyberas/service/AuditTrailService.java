package com.cyberas.service;

import com.cyberas.domain.AuditEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.transaction.Transactional;

@ApplicationScoped
public class AuditTrailService {

    @Transactional
    public void record(String actor, String action, String targetType, String targetId, String details) {
        AuditEvent event = new AuditEvent();
        event.actor = actor == null ? "system" : actor;
        event.action = action;
        event.targetType = targetType;
        event.targetId = targetId;
        event.details = details != null && details.length() > 4000 ? details.substring(0, 4000) : details;
        event.persist();
    }
}
