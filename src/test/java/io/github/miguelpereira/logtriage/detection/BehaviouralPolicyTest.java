package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;
import io.github.miguelpereira.logtriage.parser.EventType;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class BehaviouralPolicyTest {

    private static final Instant T0 = Instant.parse("2026-12-05T12:36:40Z");
    private static final String SHARED_IP = "172.28.2.254";

    private static AuthEvent event(Instant ts, EventType type, String user, boolean invalidUser, String ip, int port) {
        return new AuthEvent(ts, 13, type, user, invalidUser, ip, port, null, "raw");
    }

    @Test
    void p2BlocksIpOnClearAttackWhenNoValidLoginsExist() {
        List<AuthEvent> events = List.of(
                event(T0, EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 40001),
                event(T0.plusSeconds(1), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 40002),
                event(T0.plusSeconds(2), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 40003),
                event(T0.plusSeconds(3), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 40004),
                event(T0.plusSeconds(4), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 40005)
        );

        ReplayResult result = new CausalReplayEngine().replay(events, new BehaviouralPolicy());

        assertEquals(ThreatClass.CLEAR_ATTACK, result.highestPriorityClass());
        assertEquals(1, result.actions().size());
        PolicyAction.BlockIpAction ban = assertInstanceOf(PolicyAction.BlockIpAction.class, result.actions().get(0));
        assertEquals(SHARED_IP, ban.sourceIp());
        assertEquals(Duration.ofSeconds(600), ban.duration());
    }

    @Test
    void p2ProtectsSharedIpAndLocksOnlyTargetedValidAccountOnMixedIp() {
        List<AuthEvent> events = List.of(
                // Utilizador legítimo entra primeiro no IP CGNAT
                event(T0, EventType.ACCEPTED_PASSWORD, "alice", false, SHARED_IP, 41000),
                // Atacante atrás do mesmo NAT ataca a conta 'root' (5 falhas)
                event(T0.plusSeconds(10), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 41001),
                event(T0.plusSeconds(11), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 41002),
                event(T0.plusSeconds(12), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 41003),
                event(T0.plusSeconds(13), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 41004),
                event(T0.plusSeconds(14), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 41005),
                // Atacante tenta também um utilizador inexistente (não deve gerar LockAccountAction)
                event(T0.plusSeconds(15), EventType.INVALID_USER, "ghost", true, SHARED_IP, 41006)
        );

        ReplayResult result = new CausalReplayEngine().replay(events, new BehaviouralPolicy());

        assertEquals(ThreatClass.MIXED_IP, result.highestPriorityClass());
        assertTrue(result.actions().stream().noneMatch(a -> a instanceof PolicyAction.BlockIpAction));

        assertEquals(1, result.actions().size());
        PolicyAction.LockAccountAction lock = assertInstanceOf(PolicyAction.LockAccountAction.class, result.actions().get(0));
        assertEquals("root", lock.username());
        assertEquals(Duration.ofSeconds(600), lock.duration());
    }

    @Test
    void p2UnblocksIpWhenLegitimateUserLogsInAfterInitialBan() {
        List<AuthEvent> events = List.of(
                // Atacante dispara bloqueio de IP antes de haver atividade legítima
                event(T0, EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 42001),
                event(T0.plusSeconds(1), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 42002),
                event(T0.plusSeconds(2), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 42003),
                event(T0.plusSeconds(3), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 42004),
                event(T0.plusSeconds(4), EventType.FAILED_PASSWORD, "root", false, SHARED_IP, 42005),
                // 20 segundos depois, utilizadora legítima autentica-se a partir do mesmo IP
                event(T0.plusSeconds(24), EventType.ACCEPTED_PUBLICKEY, "alice", false, SHARED_IP, 42010)
        );

        ReplayResult result = new CausalReplayEngine().replay(events, new BehaviouralPolicy());

        assertEquals(ThreatClass.MIXED_IP, result.highestPriorityClass());
        assertEquals(2, result.actions().size());
        assertInstanceOf(PolicyAction.BlockIpAction.class, result.actions().get(0));
        PolicyAction.UnblockIpAction unblock = assertInstanceOf(PolicyAction.UnblockIpAction.class, result.actions().get(1));
        assertEquals(SHARED_IP, unblock.sourceIp());
        assertEquals(T0.plusSeconds(24), unblock.timestamp());
    }

    @Test
    void p2FlagsCompromiseRiskWithHighestPriorityWhenTargetedAccountSucceeds() {
        List<AuthEvent> events = List.of(
                // Mesmo havendo outro utilizador legítimo no IP, o compromisso da conta alvo tem prioridade máxima
                event(T0, EventType.ACCEPTED_PASSWORD, "alice", false, SHARED_IP, 43000),
                event(T0.plusSeconds(10), EventType.FAILED_PASSWORD, "bob", false, SHARED_IP, 43001),
                event(T0.plusSeconds(11), EventType.FAILED_PASSWORD, "bob", false, SHARED_IP, 43002),
                event(T0.plusSeconds(12), EventType.FAILED_PASSWORD, "bob", false, SHARED_IP, 43003),
                event(T0.plusSeconds(13), EventType.FAILED_PASSWORD, "bob", false, SHARED_IP, 43004),
                event(T0.plusSeconds(14), EventType.FAILED_PASSWORD, "bob", false, SHARED_IP, 43005),
                // Atacante acerta finalmente na password do 'bob'
                event(T0.plusSeconds(15), EventType.ACCEPTED_PASSWORD, "bob", false, SHARED_IP, 43006)
        );

        ReplayResult result = new CausalReplayEngine().replay(events, new BehaviouralPolicy());

        assertEquals(ThreatClass.COMPROMISE_RISK, result.highestPriorityClass());
        assertTrue(result.actions().stream().anyMatch(
                a -> a instanceof PolicyAction.LockAccountAction lock && lock.username().equals("bob")
        ));
    }
}