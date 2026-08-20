package com.cyberas.service;

import io.smallrye.mutiny.Multi;
import io.smallrye.mutiny.operators.multi.processors.BroadcastProcessor;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.reactive.messaging.Channel;
import org.eclipse.microprofile.reactive.messaging.Emitter;
import org.jboss.logging.Logger;

/**
 * In-memory broadcast of scan lifecycle events for SSE subscribers,
 * mirrored to Kafka when a broker is available.
 */
@ApplicationScoped
public class ScanEventBus {

    private static final Logger LOG = Logger.getLogger(ScanEventBus.class);

    private final BroadcastProcessor<ScanEvent> processor = BroadcastProcessor.create();

    @Inject
    @Channel("scan-events-out")
    Emitter<String> kafkaEmitter;

    public void publish(ScanEvent event) {
        processor.onNext(event);
        try {
            kafkaEmitter.send(event.toJson());
        } catch (Exception e) {
            LOG.debugf("Kafka unavailable, scan event not mirrored: %s", e.getMessage());
        }
    }

    public Multi<ScanEvent> stream() {
        return processor;
    }

    public static class ScanEvent {
        public Long scanId;
        public Long missionId;
        public String status;
        public int progress;
        public String tool;
        public String message;
        public long timestamp = System.currentTimeMillis();

        public static ScanEvent of(Long scanId, Long missionId, String tool, String status, int progress, String message) {
            ScanEvent event = new ScanEvent();
            event.scanId = scanId;
            event.missionId = missionId;
            event.tool = tool;
            event.status = status;
            event.progress = progress;
            event.message = message;
            return event;
        }

        public String toJson() {
            return "{\"scanId\":" + scanId + ",\"missionId\":" + missionId
                    + ",\"tool\":\"" + tool + "\",\"status\":\"" + status + "\",\"progress\":" + progress
                    + ",\"timestamp\":" + timestamp + "}";
        }
    }
}
