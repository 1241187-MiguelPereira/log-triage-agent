package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;
import io.github.miguelpereira.logtriage.parser.AuthLogParser;
import io.github.miguelpereira.logtriage.parser.EventType;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AuditCycle51RegressionTest {

    private static final Instant T0 = Instant.parse("2026-12-06T10:00:00Z");
    private static final String IP = "172.28.2.254";

    private static AuthEvent event(Instant ts, EventType type, String user, String ip, int port) {
        return new AuthEvent(ts, 100, type, user, false, ip, port, null, "raw");
    }

    @Test
    void rev01RejectsOutOfOrderTimestampsToGuaranteeCausality() {
        List<AuthEvent> outOfOrder = List.of(
                event(T0.plusSeconds(10), EventType.FAILED_PASSWORD, "root", IP, 40001),
                event(T0.plusSeconds(5), EventType.FAILED_PASSWORD, "root", IP, 40002)
        );

        CausalReplayEngine engine = new CausalReplayEngine();
        assertThrows(IllegalArgumentException.class, () -> engine.replay(outOfOrder, ThresholdPolicy.p1()));
    }

    @Test
    void rev03DoesNotTriggerCompromiseRiskWhenSuccessPrecedesFailures() {
        List<AuthEvent> events = List.of(
                // 1. Alice entra com sucesso primeiro
                event(T0, EventType.ACCEPTED_PASSWORD, "alice", IP, 41000),
                // 2. Depois ocorrem 5 falhas na conta de Alice, SEM nenhum sucesso posterior
                event(T0.plusSeconds(1), EventType.FAILED_PASSWORD, "alice", IP, 41001),
                event(T0.plusSeconds(2), EventType.FAILED_PASSWORD, "alice", IP, 41002),
                event(T0.plusSeconds(3), EventType.FAILED_PASSWORD, "alice", IP, 41003),
                event(T0.plusSeconds(4), EventType.FAILED_PASSWORD, "alice", IP, 41004),
                event(T0.plusSeconds(5), EventType.FAILED_PASSWORD, "alice", IP, 41005)
        );

        ReplayResult result = new CausalReplayEngine().replay(events, new BehaviouralPolicy());

        assertNotEquals(ThreatClass.COMPROMISE_RISK, result.highestPriorityClass());
    }

    @Test
    void rev04RequiresFailuresOnDistinctAccountForMixedIp() {
        List<AuthEvent> events = List.of(
                // Apenas a conta 'alice' existe neste IP: 1 sucesso seguido de 5 falhas na própria 'alice'
                event(T0, EventType.ACCEPTED_PASSWORD, "alice", IP, 42000),
                event(T0.plusSeconds(1), EventType.FAILED_PASSWORD, "alice", IP, 42001),
                event(T0.plusSeconds(2), EventType.FAILED_PASSWORD, "alice", IP, 42002),
                event(T0.plusSeconds(3), EventType.FAILED_PASSWORD, "alice", IP, 42003),
                event(T0.plusSeconds(4), EventType.FAILED_PASSWORD, "alice", IP, 42004),
                event(T0.plusSeconds(5), EventType.FAILED_PASSWORD, "alice", IP, 42005)
        );

        ReplayResult result = new CausalReplayEngine().replay(events, new BehaviouralPolicy());

        // Como não houve falhas numa conta distinta de 'alice', não pode ser classificado como MIXED_IP
        assertNotEquals(ThreatClass.MIXED_IP, result.highestPriorityClass());
    }

    @Test
    void rev12HandlesOversizedPidAndOutOfRangePortsWithoutThrowing() {
        AuthLogParser parser = new AuthLogParser();

        AuthEvent hugePid = parser.parseLine(
                "2026-12-06T10:00:00+00:00 victim sshd[99999999999]: Failed password for root from 172.28.2.254 port 22 ssh2"
        );
        AuthEvent port65536 = parser.parseLine(
                "2026-12-06T10:00:00+00:00 victim sshd[123]: Failed password for root from 172.28.2.254 port 65536 ssh2"
        );
        AuthEvent hugePort = parser.parseLine(
                "2026-12-06T10:00:00+00:00 victim sshd[123]: Failed password for root from 172.28.2.254 port 99999999999 ssh2"
        );

        assertEquals(EventType.UNKNOWN, hugePid.type());
        assertEquals(EventType.UNKNOWN, port65536.type());
        assertEquals(EventType.UNKNOWN, hugePort.type());
    }

    @Test
    void validatesNonPositiveDurationsInPolicyActions() {
        assertThrows(IllegalArgumentException.class,
                () -> new PolicyAction.BlockIpAction(T0, IP, Duration.ZERO));
        assertThrows(IllegalArgumentException.class,
                () -> new PolicyAction.LockAccountAction(T0, "root", Duration.ofSeconds(-10)));
    }
}
