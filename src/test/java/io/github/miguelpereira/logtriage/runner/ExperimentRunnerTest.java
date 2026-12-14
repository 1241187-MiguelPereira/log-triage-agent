package io.github.miguelpereira.logtriage.runner;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ExperimentRunnerTest {

    @TempDir
    Path tempDir;

    @Test
    void runsAllPoliciesAcrossScenarioDirectoriesAndExportsAllThreeCsvReports() throws IOException {
        Path resultsDir = tempDir.resolve("results");
        Path s7Run1 = resultsDir.resolve("S7-run1");
        Files.createDirectories(s7Run1);

        // 1. Cria um auth.log realista com 1 login legítimo + 5 falhas do atacante no mesmo IP CGNAT
        String authLog = """
                2026-12-06T10:00:00.000000+00:00 victim sshd[101]: Accepted password for alice from 172.28.2.254 port 41000 ssh2
                2026-12-06T10:00:10.000000+00:00 victim sshd[102]: Failed password for root from 172.28.2.254 port 41001 ssh2
                2026-12-06T10:00:11.000000+00:00 victim sshd[103]: Failed password for root from 172.28.2.254 port 41002 ssh2
                2026-12-06T10:00:12.000000+00:00 victim sshd[104]: Failed password for root from 172.28.2.254 port 41003 ssh2
                2026-12-06T10:00:13.000000+00:00 victim sshd[105]: Failed password for root from 172.28.2.254 port 41004 ssh2
                2026-12-06T10:00:14.000000+00:00 victim sshd[106]: Failed password for root from 172.28.2.254 port 41005 ssh2
                """;
        Files.writeString(s7Run1.resolve("auth.log"), authLog);

        // 2. Cria o truth.csv correspondente (bob tenta entrar durante o bloqueio do P1)
        String truthCsv = """
                timestamp,actor,actor_type,scenario_id,client_container,public_ip,account,intended_outcome,observed_outcome,prompt_attempts
                2026-12-06T10:00:00Z,alice,BENIGN,S7,client-test-2,172.28.2.254,alice,SUCCESS,SUCCESS,1
                2026-12-06T10:00:10Z,attacker1,ATTACKER,S7,client-test,172.28.2.254,root,FAILURE,FAILURE,5
                2026-12-06T10:00:20Z,bob,BENIGN,S7,client-test-2,172.28.2.254,bob,SUCCESS,BLOCKED,1
                """;
        Files.writeString(s7Run1.resolve("truth.csv"), truthCsv);

        Path outputDir = tempDir.resolve("reports");
        ExperimentRunner runner = new ExperimentRunner();
        ExperimentReport report = runner.runAll(resultsDir);
        CsvReportWriter.writeAll(report, outputDir);

        // 1 corrida x 4 políticas (P0, P1, P1b, P2) = 4 linhas detalhadas
        assertEquals(4, report.runRows().size());

        RunRow p1Row = report.runRows().stream()
                .filter(r -> r.policyName().equals("P1"))
                .findFirst()
                .orElseThrow();
        RunRow p2Row = report.runRows().stream()
                .filter(r -> r.policyName().equals("P2"))
                .findFirst()
                .orElseThrow();

        // P1 bloqueia o IP inteiro -> bob fica bloqueado (1/2 inocentes = 0.5)
        assertEquals(1, p1Row.metrics().benignAttemptsBlocked());
        assertEquals(0.5, p1Row.metrics().collateralDamageRate(), 1e-6);

        // P2 deteta MIXED_IP e tranca só 'root' -> bob passa livre (0 dano colateral)
        assertEquals(0, p2Row.metrics().benignAttemptsBlocked());
        assertEquals(0.0, p2Row.metrics().collateralDamageRate(), 1e-6);

        // Confirma que os 3 ficheiros CSV foram escritos no disco
        assertTrue(Files.exists(outputDir.resolve("runs-detailed.csv")));
        assertTrue(Files.exists(outputDir.resolve("summary-by-scenario.csv")));
        assertTrue(Files.exists(outputDir.resolve("p2-confusion-matrix.csv")));

        List<String> detailedLines = Files.readAllLines(outputDir.resolve("runs-detailed.csv"));
        assertEquals(5, detailedLines.size()); // cabeçalho + 4 linhas
    }
}
