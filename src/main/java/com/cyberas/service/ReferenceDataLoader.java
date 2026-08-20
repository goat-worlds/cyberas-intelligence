package com.cyberas.service;

import com.cyberas.domain.Control;
import com.cyberas.domain.MappingRule;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.transaction.Transactional;
import org.jboss.logging.Logger;

/**
 * Seeds the compliance control referential (ISO 27001/27002 + NIST CSF) and
 * default mapping rules when the tables are empty. Both remain editable data.
 */
@ApplicationScoped
public class ReferenceDataLoader {

    private static final Logger LOG = Logger.getLogger(ReferenceDataLoader.class);

    @Transactional
    void onStart(@Observes StartupEvent event) {
        if (Control.count() == 0) {
            seedControls();
            LOG.info("Seeded compliance controls referential");
        }
        if (MappingRule.count() == 0) {
            seedMappingRules();
            LOG.info("Seeded default finding->control mapping rules");
        }
    }

    private void seedControls() {
        control(Control.Framework.ISO27001, "A.5.7", "Threat intelligence",
                "Collecte et analyse d'informations sur les menaces");
        control(Control.Framework.ISO27001, "A.8.8", "Management of technical vulnerabilities",
                "Gestion des vulnérabilités techniques");
        control(Control.Framework.ISO27001, "A.8.9", "Configuration management",
                "Gestion des configurations");
        control(Control.Framework.ISO27001, "A.8.20", "Networks security",
                "Sécurité des réseaux");
        control(Control.Framework.ISO27001, "A.8.24", "Use of cryptography",
                "Utilisation de la cryptographie");
        control(Control.Framework.ISO27001, "A.8.26", "Application security requirements",
                "Exigences de sécurité applicative");
        control(Control.Framework.ISO27001, "A.5.15", "Access control",
                "Contrôle d'accès");
        control(Control.Framework.ISO27001, "A.8.5", "Secure authentication",
                "Authentification sécurisée");
        control(Control.Framework.ISO27002, "8.8", "Management of technical vulnerabilities",
                "Identification et traitement des vulnérabilités techniques");
        control(Control.Framework.ISO27002, "8.20", "Networks security",
                "Protection des réseaux et services réseau");
        control(Control.Framework.NIST_CSF, "ID.RA-1", "Asset vulnerabilities identified",
                "Les vulnérabilités des actifs sont identifiées et documentées");
        control(Control.Framework.NIST_CSF, "ID.RA-5", "Threats, vulnerabilities and impacts used for risk",
                "Menaces, vulnérabilités et impacts alimentent l'analyse de risque");
        control(Control.Framework.NIST_CSF, "PR.DS-2", "Data-in-transit protected",
                "Les données en transit sont protégées");
        control(Control.Framework.NIST_CSF, "PR.AC-1", "Identities and credentials managed",
                "Gestion des identités et des authentifiants");
        control(Control.Framework.NIST_CSF, "PR.IP-12", "Vulnerability management plan",
                "Un plan de gestion des vulnérabilités est développé et appliqué");
        control(Control.Framework.NIST_CSF, "DE.CM-8", "Vulnerability scans performed",
                "Des scans de vulnérabilités sont réalisés");
    }

    private void seedMappingRules() {
        rule(MappingRule.MatchType.CVE, "cve-", Control.Framework.ISO27001, "A.8.8",
                "Toute vulnérabilité référencée CVE relève de la gestion des vulnérabilités techniques");
        rule(MappingRule.MatchType.CVE, "cve-", Control.Framework.NIST_CSF, "ID.RA-1",
                "CVE identifiée sur un actif");
        rule(MappingRule.MatchType.SEVERITY, "critical", Control.Framework.NIST_CSF, "ID.RA-5",
                "Sévérité critique: impact direct sur l'analyse de risque");
        rule(MappingRule.MatchType.KEYWORD, "ssl", Control.Framework.ISO27001, "A.8.24",
                "Faiblesse de chiffrement TLS/SSL");
        rule(MappingRule.MatchType.KEYWORD, "tls", Control.Framework.NIST_CSF, "PR.DS-2",
                "Protection des données en transit");
        rule(MappingRule.MatchType.KEYWORD, "certificate", Control.Framework.ISO27001, "A.8.24",
                "Gestion des certificats et cryptographie");
        rule(MappingRule.MatchType.KEYWORD, "password", Control.Framework.ISO27001, "A.8.5",
                "Faiblesse d'authentification");
        rule(MappingRule.MatchType.KEYWORD, "authentication", Control.Framework.NIST_CSF, "PR.AC-1",
                "Gestion des identités et authentifiants");
        rule(MappingRule.MatchType.KEYWORD, "default credential", Control.Framework.ISO27001, "A.5.15",
                "Comptes/identifiants par défaut");
        rule(MappingRule.MatchType.KEYWORD, "injection", Control.Framework.ISO27001, "A.8.26",
                "Défaut de sécurité applicative (injection)");
        rule(MappingRule.MatchType.KEYWORD, "cross-site", Control.Framework.ISO27001, "A.8.26",
                "Défaut de sécurité applicative (XSS/CSRF)");
        rule(MappingRule.MatchType.KEYWORD, "open port", Control.Framework.ISO27001, "A.8.20",
                "Exposition réseau non maîtrisée");
        rule(MappingRule.MatchType.SOURCE, "nmap", Control.Framework.NIST_CSF, "DE.CM-8",
                "Constatation issue d'un scan réseau");
        rule(MappingRule.MatchType.SOURCE, "nessus", Control.Framework.NIST_CSF, "DE.CM-8",
                "Constatation issue d'un scan de vulnérabilités");
        rule(MappingRule.MatchType.SOURCE, "zap", Control.Framework.ISO27001, "A.8.26",
                "Constatation issue d'un scan applicatif");
        rule(MappingRule.MatchType.KEYWORD, "outdated", Control.Framework.NIST_CSF, "PR.IP-12",
                "Composant obsolète: plan de gestion des vulnérabilités");
    }

    private void control(Control.Framework framework, String reference, String title, String description) {
        Control control = new Control();
        control.framework = framework;
        control.reference = reference;
        control.title = title;
        control.description = description;
        control.persist();
    }

    private void rule(MappingRule.MatchType type, String value, Control.Framework framework,
                      String reference, String rationale) {
        MappingRule rule = new MappingRule();
        rule.matchType = type;
        rule.matchValue = value;
        rule.framework = framework;
        rule.controlReference = reference;
        rule.rationale = rationale;
        rule.persist();
    }
}
