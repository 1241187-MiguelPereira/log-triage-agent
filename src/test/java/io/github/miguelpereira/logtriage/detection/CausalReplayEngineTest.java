package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;
import io.github.miguelpereira.logtriage.parser.EventType;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class CausalReplayEngineTest {

    private static final Instant T0 = Instant.parse("2026-12-05T12:36:40Z");

    private static AuthEvent failedPassword(Instant ts, String user, String ip, int port) {
        return new AuthEvent(
                ts, 13, EventType.FAILED_PASSWORD, user, false, ip, port, null, "raw"
        );
    }

    @Test
    void p0NoOpPolicyNeverEmitsActionsAndClassifiesAsNormal() {
        List<AuthEvent> events = List.of(
                failedPassword(T0, "root", "172.28.2.254", 40001),
                failedPassword(T0.plusSeconds(2), "root", "172.28.2.254", 40001),
                failedPassword(T0.plusSeconds(4), "root", "172.28.2.254", 40001)
        );

        CausalReplayEngine engine = new CausalReplayEngine();
        ReplayResult result = engine.replay(events, new NoOpPolicy());

        assertTrue(result.actions().isEmpty());
        assertEquals(ThreatClass.NORMAL, result.highestPriorityClass());
    }

    @Test
    void engineTracksBlockExpirationCausallyAcrossTimestamps() {
        // Política de teste: bloqueia o IP durante 600s se ainda não estiver bloqueado
        DetectionPolicy blockOnceIfUnblocked = (event, ctx) -> {
            if (event.sourceIp() != null && !ctx.isIpBlocked(event.sourceIp())) {
                return new StepOutcome(
                        ThreatClass.CLEAR_ATTACK,
                        List.of(new PolicyAction.BlockIpAction(
                                event.timestamp(), event.sourceIp(), Duration.ofSeconds(600)
                        ))
                );
            }
            return StepOutcome.normal();
        };

        List<AuthEvent> events = List.of(
                failedPassword(T0, "miguel", "172.28.2.254", 50001),                  // t = 0s -> bloqueia até 600s
                failedPassword(T0.plusSeconds(100), "miguel", "172.28.2.254", 50002), // t = 100s -> ainda bloqueado (suprimido)
                failedPassword(T0.plusSeconds(599), "miguel", "172.28.2.254", 50003), // t = 599s -> ainda bloqueado (suprimido)
                failedPassword(T0.plusSeconds(600), "miguel", "172.28.2.254", 50004)  // t = 600s -> ban expirou, volta a bloquear
        );

        CausalReplayEngine engine = new CausalReplayEngine();
        ReplayResult result = engine.replay(events, blockOnceIfUnblocked);

        assertEquals(2, result.actions().size());
        assertEquals(T0, result.actions().get(0).timestamp());
        assertEquals(T0.plusSeconds(600), result.actions().get(1).timestamp());
    }

    @Test
    void engineIgnoresEventsWithoutTimestampSuchAsUnknownLines() {
        AuthEvent unknownLine = new AuthEvent(
                null, -1, EventType.UNKNOWN, null, false, null, null, null, "malformed line"
        );

        CausalReplayEngine engine = new CausalReplayEngine();
        ReplayResult result = engine.replay(List.of(unknownLine), new NoOpPolicy());

        assertTrue(result.actions().isEmpty());
        assertEquals(ThreatClass.NORMAL, result.highestPriorityClass());
    }
}
