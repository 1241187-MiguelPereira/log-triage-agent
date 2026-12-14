package io.github.miguelpereira.logtriage.evaluation;

import io.github.miguelpereira.logtriage.detection.*;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RunEvaluatorTest {

    private static final Instant T0 = Instant.parse("2026-12-06T10:00:00Z");

    @Test
    void parsesTruthCsvAndComputesCollateralDamageAndSecurityEffectiveness() {
        String csv = """
                timestamp,actor,actor_type,scenario_id,client_container,public_ip,account,intended_outcome,observed_outcome,prompt_attempts
                2026-12-06T10:00:00Z,attacker1,ATTACKER,S7,client-test,172.28.2.254,root,FAILURE,FAILURE,6
                2026-12-06T10:00:10Z,attacker1,ATTACKER,S7,client-test,172.28.2.254,root,FAILURE,FAILURE,6
                2026-12-06T10:00:20Z,alice,BENIGN,S7,client-test-2,172.28.2.254,alice,SUCCESS,BLOCKED,1
                2026-12-06T10:00:30Z,bob,BENIGN,S7,client-test-2,172.28.2.254,bob,SUCCESS,BLOCKED,1
                """;

        List<TruthRecord> truth = TruthCsvReader.parseLines(csv.lines().toList());
        assertEquals(4, truth.size());

        // Simula P1: bloqueia o IP inteiro em T0 + 5s durante 600s
        ReplayResult p1Replay = new ReplayResult(
                List.of(new PolicyAction.BlockIpAction(T0.plusSeconds(5), "172.28.2.254", Duration.ofSeconds(600))),
                List.of(new StepOutcome(ThreatClass.CLEAR_ATTACK, List.of()))
        );

        RunMetrics metrics = new RunEvaluator().evaluate(truth, p1Replay);

        // Dano colateral: tanto alice como bob tentaram entrar dentro da janela [T0+5s, T0+605s)
        assertEquals(2, metrics.benignAttemptsTotal());
        assertEquals(2, metrics.benignAttemptsBlocked());
        assertEquals(1.0, metrics.collateralDamageRate(), 1e-6);
        assertEquals(2, metrics.distinctBenignUsersAffected());

        // Eficácia de segurança: 1 tentativa do atacante após T0+5s, atraso de 5s
        assertEquals(2, metrics.attackerAttemptsTotal());
        assertEquals(1, metrics.attackerAttemptsAfterFirstAction());
        assertEquals(OptionalDuration(Duration.ofSeconds(5)), metrics.detectionDelay());
        assertFalse(metrics.episodeMissed());
        assertFalse(metrics.maliciousSuccessBeforeAction());
    }

    @Test
    void respectsEarlyUnblockIpActionWhenCalculatingCollateralDamageWindow() {
        String csv = """
                timestamp,actor,actor_type,scenario_id,client_container,public_ip,account,intended_outcome,observed_outcome,prompt_attempts
                2026-12-06T10:00:00Z,attacker1,ATTACKER,S7,client-test,172.28.2.254,root,FAILURE,FAILURE,6
                2026-12-06T10:00:24Z,alice,BENIGN,S7,client-test-2,172.28.2.254,alice,SUCCESS,SUCCESS,1
                2026-12-06T10:00:40Z,bob,BENIGN,S7,client-test-2,172.28.2.254,bob,SUCCESS,SUCCESS,1
                """;

        List<TruthRecord> truth = TruthCsvReader.parseLines(csv.lines().toList());

        // P2 bloqueia IP em T0+4s, mas desbloqueia em T0+24s e tranca apenas a conta 'root'
        ReplayResult p2Replay = new ReplayResult(
                List.of(
                        new PolicyAction.BlockIpAction(T0.plusSeconds(4), "172.28.2.254", Duration.ofSeconds(600)),
                        new PolicyAction.UnblockIpAction(T0.plusSeconds(24), "172.28.2.254", "valid_login"),
                        new PolicyAction.LockAccountAction(T0.plusSeconds(25), "root", Duration.ofSeconds(600))
                ),
                List.of(new StepOutcome(ThreatClass.MIXED_IP, List.of()))
        );

        RunMetrics metrics = new RunEvaluator().evaluate(truth, p2Replay);

        // Nem alice (em T0+24s, instante do unblock) nem bob (em T0+40s) ficam bloqueados
        assertEquals(0, metrics.benignAttemptsBlocked());
        assertEquals(0.0, metrics.collateralDamageRate(), 1e-6);
        assertEquals(0, metrics.distinctBenignUsersAffected());
        assertEquals(ThreatClass.MIXED_IP, metrics.expectedClass());
        assertEquals(ThreatClass.MIXED_IP, metrics.predictedClass());
    }

    @Test
    void detectsMissedAttacksAndMaliciousSuccessBeforeAction() {
        String csv = """
                timestamp,actor,actor_type,scenario_id,client_container,public_ip,account,intended_outcome,observed_outcome,prompt_attempts
                2026-12-06T10:00:00Z,attacker1,ATTACKER,S6,client-test,172.28.2.254,targetuser,FAILURE,FAILURE,5
                2026-12-06T10:00:15Z,attacker1,ATTACKER,S6,client-test,172.28.2.254,targetuser,SUCCESS,SUCCESS,1
                """;

        List<TruthRecord> truth = TruthCsvReader.parseLines(csv.lines().toList());
        ReplayResult p0Replay = new ReplayResult(List.of(), List.of());

        RunMetrics metrics = new RunEvaluator().evaluate(truth, p0Replay);

        assertTrue(metrics.episodeMissed());
        assertTrue(metrics.maliciousSuccessBeforeAction());
        assertTrue(metrics.detectionDelay().isEmpty());
        assertEquals(2, metrics.attackerAttemptsAfterFirstAction());
        assertEquals(ThreatClass.COMPROMISE_RISK, metrics.expectedClass());
    }

    @Test
    void computesConfusionMatrixPrecisionAndRecallPerClass() {
        ConfusionMatrix matrix = new ConfusionMatrix();
        matrix.record(ThreatClass.MIXED_IP, ThreatClass.MIXED_IP);
        matrix.record(ThreatClass.MIXED_IP, ThreatClass.CLEAR_ATTACK);
        matrix.record(ThreatClass.CLEAR_ATTACK, ThreatClass.CLEAR_ATTACK);

        assertEquals(1.0, matrix.precision(ThreatClass.MIXED_IP), 1e-6);
        assertEquals(0.5, matrix.recall(ThreatClass.MIXED_IP), 1e-6);
        assertEquals(0.5, matrix.precision(ThreatClass.CLEAR_ATTACK), 1e-6);
        assertEquals(1.0, matrix.recall(ThreatClass.CLEAR_ATTACK), 1e-6);
        assertEquals(0.0, matrix.precision(ThreatClass.NORMAL), 1e-6);
    }

    private static java.util.Optional<Duration> OptionalDuration(Duration d) {
        return java.util.Optional.of(d);
    }
}
