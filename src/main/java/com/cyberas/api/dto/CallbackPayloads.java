package com.cyberas.api.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;

public final class CallbackPayloads {

    private CallbackPayloads() {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class StatusUpdate {
        public String status;
        public Integer progress;
        public String message;
        public String externalExecutionId;
        public String tool;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class FindingsBatch {
        public String tool;
        public List<RawFinding> findings;
        public List<DiscoveredAsset> discoveredAssets;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Completion {
        public String status;
        public String tool;
        public String error;
        public Integer findingsCount;
    }
}
