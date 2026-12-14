package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;
import io.github.miguelpereira.logtriage.parser.AuthLogParser;
import io.github.miguelpereira.logtriage.parser.EventType;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ThresholdPolicyTest {

    private static final Instant T0 = Instant.parse("2026-12-05T12:36:40Z");

    private static AuthEvent event(Instant ts, EventType type, String user, String ip, int port) {
        return new AuthEvent(ts, 13, type, user, false, ip, port, null, "raw");
    }

    @Test
    void p1BansSourceIpFor600sOnFifthFailureHitWithinFindtime() {
        List<AuthEvent> events = List.of(
                event(T0, EventType.PAM_AUTH_FAILURE, "miguel", "172.28.2.254", 40001), // 0 hits
                event(T0.plusSeconds(1), EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40001), // hit 1
                event(T0.plusSeconds(2), EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40001), // hit 2
                event(T0.plusSeconds(3), EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40001), // hit 3
                event(T0.plusSeconds(4), EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40001), // hit 4
                event(T0.plusSeconds(5), EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40001)  // hit 5 -> BAN!
        );

        ReplayResult result = new CausalReplayEngine().replay(events, ThresholdPolicy.p1());

        assertEquals(1, result.actions().size());
        PolicyAction.BlockIpAction ban = assertInstanceOf(PolicyAction.BlockIpAction.class, result.actions().get(0));
        assertEquals("172.28.2.254", ban.sourceIp());
        assertEquals(T0.plusSeconds(5), ban.timestamp());
        assertEquals(Duration.ofSeconds(600), ban.duration());
        assertEquals(ThreatClass.CLEAR_ATTACK, result.highestPriorityClass());
    }

    @Test
    void p1DoesNotBanWhenOldHitsSlideOutOf600sFindtimeWindow() {
        List<AuthEvent> events = List.of(
                event(T0, EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40001),               // hit 1 (expira em > 600s)
                event(T0.plusSeconds(601), EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40002), // 1 na janela
                event(T0.plusSeconds(602), EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40002), // 2 na janela
                event(T0.plusSeconds(603), EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40002), // 3 na janela
                event(T0.plusSeconds(604), EventType.FAILED_PASSWORD, "miguel", "172.28.2.254", 40002)  // 4 na janela -> sem ban
        );

        ReplayResult result = new CausalReplayEngine().replay(events, ThresholdPolicy.p1());

        assertTrue(result.actions().isEmpty());
        assertEquals(ThreatClass.NORMAL, result.highestPriorityClass());
    }

    @Test
    void p1bAbsorbsNineBenignHitsAndBansFor300sOnTwelfthHit() {
        // 3 utilizadores legítimos x 3 tentativas = 9 hits (abaixo de 12), seguidos de mais 3 hits = 12
        var builder = new java.util.ArrayList<AuthEvent>();
        for (int i = 0; i < 12; i++) {
            builder.add(event(T0.plusSeconds(i * 5L), EventType.FAILED_PASSWORD, "user0" + (i % 4 + 1), "172.28.2.254", 50000 + i));
        }

        ReplayResult result = new CausalReplayEngine().replay(builder, ThresholdPolicy.p1b());

        assertEquals(1, result.actions().size());
        PolicyAction.BlockIpAction ban = assertInstanceOf(PolicyAction.BlockIpAction.class, result.actions().get(0));
        assertEquals(T0.plusSeconds(55), ban.timestamp()); // 12.º hit (i = 11 -> 55s)
        assertEquals(Duration.ofSeconds(300), ban.duration());
    }

    @Test
    void replaysRealHydraCalibrationLogWithExactTriggerTimestampsForP1AndP1b() throws IOException {
        AuthLogParser parser = new AuthLogParser();
        List<AuthEvent> events = Files.readAllLines(Path.of("samples/lab-hydra-calibration.log"))
                .stream()
                .map(parser::parseLine)
                .toList();

        CausalReplayEngine engine = new CausalReplayEngine();

        ReplayResult p1Result = engine.replay(events, ThresholdPolicy.p1());
        assertEquals(1, p1Result.actions().size());
        assertEquals(Instant.parse("2026-12-05T12:37:01.295048Z"), p1Result.actions().get(0).timestamp());

        ReplayResult p1bResult = engine.replay(events, ThresholdPolicy.p1b());
        assertEquals(1, p1bResult.actions().size());
        assertEquals(Instant.parse("2026-12-05T12:37:44.893030Z"), p1bResult.actions().get(0).timestamp());
    }
}