package com.cyberas.api.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.List;

/** Asset reported by a discovery scan (Nmap) or an agent inventory (Wazuh). */
@JsonIgnoreProperties(ignoreUnknown = true)
public class DiscoveredAsset {
    public String ip;
    public String hostname;
    public String operatingSystem;
    public String type;
    public String url;
    public List<Integer> openPorts;
    public String agentId;
}
