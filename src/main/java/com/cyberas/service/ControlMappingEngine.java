package com.cyberas.service;

import com.cyberas.domain.Control;
import com.cyberas.domain.FindingControlMapping;
import com.cyberas.domain.MappingRule;
import com.cyberas.domain.ScanFinding;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.transaction.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Applies database-stored rules to associate findings with ISO 27001/27002/
 * 27005/27701 and NIST CSF controls. Rules are data, editable at runtime.
 */
@ApplicationScoped
public class ControlMappingEngine {

    @Transactional
    public List<FindingControlMapping> map(ScanFinding finding) {
        List<MappingRule> rules = MappingRule.listAll();
        List<FindingControlMapping> created = new ArrayList<>();
        for (MappingRule rule : rules) {
            if (!matches(rule, finding)) {
                continue;
            }
            Control control = Control.find("framework = ?1 and reference = ?2",
                    rule.framework, rule.controlReference).firstResult();
            if (control == null) {
                continue;
            }
            long existing = FindingControlMapping.count("findingId = ?1 and controlId = ?2", finding.id, control.id);
            if (existing > 0) {
                continue;
            }
            FindingControlMapping mapping = new FindingControlMapping();
            mapping.findingId = finding.id;
            mapping.controlId = control.id;
            mapping.rationale = rule.rationale;
            mapping.persist();
            created.add(mapping);
        }
        return created;
    }

    private boolean matches(MappingRule rule, ScanFinding finding) {
        String value = rule.matchValue.toLowerCase(Locale.ROOT);
        return switch (rule.matchType) {
            case CWE -> finding.cwe != null && finding.cwe.toLowerCase(Locale.ROOT).contains(value);
            case CVE -> finding.cve != null && finding.cve.toLowerCase(Locale.ROOT).contains(value);
            case SOURCE -> finding.source != null && finding.source.toLowerCase(Locale.ROOT).equals(value);
            case SEVERITY -> finding.severity.name().toLowerCase(Locale.ROOT).equals(value);
            case KEYWORD -> {
                String haystack = ((finding.title == null ? "" : finding.title) + " "
                        + (finding.description == null ? "" : finding.description)).toLowerCase(Locale.ROOT);
                yield haystack.contains(value);
            }
        };
    }
}
