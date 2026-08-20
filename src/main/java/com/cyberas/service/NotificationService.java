package com.cyberas.service;

import com.cyberas.domain.Notification;
import io.quarkus.mailer.Mail;
import io.quarkus.mailer.Mailer;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Multi-channel notifications: in-app (persisted), email, generic webhook and
 * Slack. Only the in-app channel is mandatory; the others activate when
 * configured.
 */
@ApplicationScoped
public class NotificationService {

    private static final Logger LOG = Logger.getLogger(NotificationService.class);
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Inject
    Mailer mailer;

    @ConfigProperty(name = "cyberas.notifications.email.enabled", defaultValue = "false")
    boolean emailEnabled;

    @ConfigProperty(name = "cyberas.notifications.email.to")
    Optional<String> emailTo;

    @ConfigProperty(name = "cyberas.notifications.webhook.url")
    Optional<String> webhookUrl;

    @ConfigProperty(name = "cyberas.notifications.slack.webhook-url")
    Optional<String> slackWebhookUrl;

    @Transactional
    public Notification notify(String type, Long missionId, String severity, String title, String message) {
        Notification notification = new Notification();
        notification.type = type;
        notification.missionId = missionId;
        notification.severity = severity;
        notification.title = title;
        notification.message = message;

        List<String> channels = new ArrayList<>();
        channels.add("app");

        if (emailEnabled && emailTo.isPresent()) {
            try {
                mailer.send(Mail.withText(emailTo.get(), "[CYBERAS] " + title, message));
                channels.add("email");
            } catch (Exception e) {
                LOG.warnf("Email notification failed: %s", e.getMessage());
            }
        }
        webhookUrl.ifPresent(url -> {
            if (postJson(url, "{\"type\":\"" + type + "\",\"title\":" + json(title) + ",\"message\":" + json(message) + "}")) {
                channels.add("webhook");
            }
        });
        slackWebhookUrl.ifPresent(url -> {
            if (postJson(url, "{\"text\":" + json("[" + type + "] " + title + " — " + message) + "}")) {
                channels.add("slack");
            }
        });

        notification.channelsSent = String.join(",", channels);
        notification.persist();
        return notification;
    }

    private boolean postJson(String url, String body) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                    .header("Content-Type", "application/json")
                    .timeout(Duration.ofSeconds(5))
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<Void> response = HTTP.send(request, HttpResponse.BodyHandlers.discarding());
            return response.statusCode() < 300;
        } catch (Exception e) {
            LOG.warnf("Webhook notification failed (%s): %s", url, e.getMessage());
            return false;
        }
    }

    private String json(String value) {
        return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }
}
