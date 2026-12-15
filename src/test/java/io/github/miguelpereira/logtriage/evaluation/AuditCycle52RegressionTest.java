package io.github.miguelpereira.logtriage.evaluation;

import io.github.miguelpereira.logtriage.detection.PolicyAction;
import io.github.miguelpereira.logtriage.detection.ReplayResult;
import io.github.miguelpereira.logtriage.detection.ThreatClass;
import io.github.miguelpereira.logtriage.runner.CsvReportWriter;
import io.github.miguelpereira.logtriage.runner.ExperimentReport;
import io.github.miguelpereira.logtriage.runner.ExperimentRunner;
import io.github.miguelpereira.logtriage.runner.SummaryRow;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AuditCycle52RegressionTest {

    private static final Instant T0 = Instant.parse("2026-12-06T10:00:00Z");

    @Test
    void rev06IgnoresUnrelatedEarlierBlockWhenComputingDetectionDelay() {
        List<TruthRecord> truth = List.of(
                new TruthRecord(T0.plusSeconds(10), "attacker1", ActorType.ATTACKER, "S1",
                        "client-test", "172.28.2.200", "root", "FAILURE", "FAILURE", 5)
        );

        // Bloqueio num IP diferente (172.28.2.99) 5 segundos ANTES do ataque começar
        ReplayResult replay = new ReplayResult(
                List.of(new PolicyAction.BlockIpAction(T0.plusSeconds(5), "172.28.2.99", Duration.ofSeconds(600))),
                List.of()
        );

        RunMetrics metrics = new RunEvaluator().evaluate(truth, replay);

        assertTrue(metrics.episodeMissed());
        assertTrue(metrics.detectionDelay().isEmpty());
        assertTrue(metrics.firstRelevantActionTimestamp().isEmpty());
    }

    @Test
    void rev07SplitsBlockedAndUnblockedAttackerAttemptsAfterAction() {
        List<TruthRecord> truth = List.of(
                new TruthRecord(T0, "attacker1", ActorType.ATTACKER, "S7",
                        "client-test", "172.28.2.254", "root", "FAILURE", "FAILURE", 5),
                // Tentativa enquanto o IP está bloqueado (t+15s)
                new TruthRecord(T0.plusSeconds(15), "attacker1", ActorType.ATTACKER, "S7",
                        "client-test", "172.28.2.254", "root", "FAILURE", "BLOCKED", 1),
                // Tentativa depois de o P2 desbloquear o IP antecipadamente (t+30s)
                new TruthRecord(T0.plusSeconds(30), "attacker1", ActorType.ATTACKER, "S7",
                        "client-test", "172.28.2.254", "root", "FAILURE", "FAILURE", 1)
        );

        ReplayResult replay = new ReplayResult(
                List.of(
                        new PolicyAction.BlockIpAction(T0.plusSeconds(10), "172.28.2.254", Duration.ofSeconds(600)),
                        new PolicyAction.UnblockIpAction(T0.plusSeconds(20), "172.28.2.254", "valid_login_on_shared_ip")
                ),
                List.of()
        );

        RunMetrics metrics = new RunEvaluator().evaluate(truth, replay);

        assertEquals(2, metrics.attackerAttemptsAfterFirstAction());
        assertEquals(1, metrics.attackerAttemptsBlockedAfterAction());
        assertEquals(1, metrics.attackerAttemptsUnblockedAfterAction());
    }

    @Test
    void rev09AndRev10SeparateConcurrencyConfigsAndExportEmptyDelayWhenUndetected(@TempDir Path tempDir) throws IOException {
        Path resultsDir = tempDir.resolve("results");
        Path s1T1 = resultsDir.resolve("S1-t1-run1");
        Path s1T16 = resultsDir.resolve("S1-t16-run1");
        Files.createDirectories(s1T1);
        Files.createDirectories(s1T16);

        // Apenas 2 falhas (nenhuma política P0/P1/P1b/P2 dispara bloqueio)
        String log = """
                2026-12-06T10:00:00+00:00 victim sshd[101]: Failed password for root from 172.28.2.200 port 41001 ssh2
                2026-12-06T10:00:01+00:00 victim sshd[102]: Failed password for root from 172.28.2.200 port 41002 ssh2
                """;
        String truth = """
                timestamp,actor,actor_type,scenario_id,client_container,public_ip,account,intended_outcome,observed_outcome,prompt_attempts
                2026-12-06T10:00:00Z,attacker1,ATTACKER,S1,client-test,172.28.2.200,root,FAILURE,FAILURE,2
                """;

        Files.writeString(s1T1.resolve("auth.log"), log);
        Files.writeString(s1T1.resolve("truth.csv"), truth);
        Files.writeString(s1T1.resolve("run-metadata.json"), "{\"scenario_id\":\"S1\",\"threads\":1}");

        Files.writeString(s1T16.resolve("auth.log"), log);
        Files.writeString(s1T16.resolve("truth.csv"), truth);
        Files.writeString(s1T16.resolve("run-metadata.json"), "{\"scenario_id\":\"S1\",\"threads\":16}");

        ExperimentReport report = new ExperimentRunner().runAll(resultsDir);

        // 2 configurações distintas (S1-t1 e S1-t16) x 4 políticas = 8 linhas de resumo (não misturadas!)
        assertEquals(8, report.summaryRows().size());

        SummaryRow p0T1 = report.summaryRows().stream()
                .filter(s -> s.configId().equals("S1-t1") && s.policyName().equals("P0"))
                .findFirst()
                .orElseThrow();

        assertEquals(0, p0T1.detectedEpisodes());
        assertTrue(p0T1.detectionDelayMsMean().isEmpty());
        assertTrue(p0T1.detectionDelayMsStd().isEmpty());

        Path outDir = tempDir.resolve("reports");
        CsvReportWriter.writeAll(report, outDir);
        String summaryCsv = Files.readString(outDir.resolve("summary-by-scenario.csv"));
        assertTrue(summaryCsv.contains("S1,S1-t1,P0,1,"));
        assertTrue(summaryCsv.contains("S1,S1-t16,P0,1,"));
        assertFalse(summaryCsv.contains(",0.00,0.00,1,")); // nunca escreve 0.00 ms quando não detetou
    }
}
