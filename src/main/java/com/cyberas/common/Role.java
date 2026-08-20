package com.cyberas.common;

public enum Role {
    ADMIN("admin"),
    RSSI("rssi"),
    AUDITOR("auditeur"),
    AUDITEE("audite"),
    VIEWER("viewer");

    private final String legacyName;

    Role(String legacyName) {
        this.legacyName = legacyName;
    }

    public String legacyName() {
        return legacyName;
    }

    public static Role from(String value) {
        if (value == null || value.isBlank()) {
            return VIEWER;
        }
        String normalized = value.trim().toLowerCase();
        for (Role role : values()) {
            if (role.legacyName.equals(normalized) || role.name().toLowerCase().equals(normalized)) {
                return role;
            }
        }
        if (normalized.startsWith("audit")) {
            return AUDITOR;
        }
        return VIEWER;
    }
}
