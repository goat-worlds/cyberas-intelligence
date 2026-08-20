package com.cyberas.api.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * Tool-agnostic finding payload sent by the n8n normalization steps.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public class RawFinding {
    public String title;
    public String description;
    /** CRITICAL/HIGH/MEDIUM/LOW/INFO or a numeric tool severity. */
    public String severity;
    public Double cvssScore;
    public String cvssVector;
    public String cve;
    public String cwe;
    public String wasc;
    public String evidence;
    /** Tool wording varies: remediation or solution. */
    public String remediation;
    public String solution;
    public Integer port;
    public String protocol;
    public String pluginId;
    public String pluginName;
    /** Host identity used to attach the finding to an asset. */
    public String host;
    public String ip;
    public String hostname;
    public String url;
    public String method;
    public String parameter;
    public String confidence;
    public String source;
}
