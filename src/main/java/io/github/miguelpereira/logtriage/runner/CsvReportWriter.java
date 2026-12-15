package io.github.miguelpereira.logtriage.runner;

import io.github.miguelpereira.logtriage.detection.ThreatClass;
import io.github.miguelpereira.logtriage.evaluation.ConfusionMatrix;
import io.github.miguelpereira.logtriage.evaluation.RunMetrics;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.OptionalDouble;

public final class CsvReportWriter {

    private CsvReportWriter() {
    }

    public static void writeAll(ExperimentReport report, Path outputDir) throws IOException {
        Files.createDirectories(outputDir);
        writeDetailedRuns(report.runRows(), outputDir.resolve("runs-detailed.csv"));
        writeSummary(report.summaryRows(), outputDir.resolve("summary-by-scenario.csv"));
        writeConfusionMatrix(report.p2ConfusionMatrix(), outputDir.resolve("p2-confusion-matrix.csv"));
    }

    private static void writeDetailedRuns(List<RunRow> rows, Path file) throws IOException {
        List<String> lines = new ArrayList<>();
        lines.add("run_id,scenario_id,config_id,policy,expected_class,predicted_class,benign_total,benign_blocked,collateral_damage_rate,distinct_benign_users_affected,attacker_total,attacker_after_first_action,attacker_blocked_after_action,attacker_unblocked_after_action,detection_delay_ms,episode_missed,malicious_success_before_action,first_action_timestamp,log_lines,processing_time_ms");
        for (RunRow row : rows) {
            RunMetrics m = row.metrics();
            String delayStr = m.detectionDelay().map(d -> Long.toString(d.toMillis())).orElse("");
            String firstTsStr = row.firstActionTimestamp().map(Object::toString).orElse("");
            lines.add(String.format(
                    Locale.ROOT,
                    "%s,%s,%s,%s,%s,%s,%d,%d,%.6f,%d,%d,%d,%d,%d,%s,%b,%b,%s,%d,%d",
                    row.runId(),
                    m.scenarioId(),
                    row.configId(),
                    row.policyName(),
                    m.expectedClass(),
                    m.predictedClass(),
                    m.benignAttemptsTotal(),
                    m.benignAttemptsBlocked(),
                    m.collateralDamageRate(),
                    m.distinctBenignUsersAffected(),
                    m.attackerAttemptsTotal(),
                    m.attackerAttemptsAfterFirstAction(),
                    m.attackerAttemptsBlockedAfterAction(),
                    m.attackerAttemptsUnblockedAfterAction(),
                    delayStr,
                    m.episodeMissed(),
                    m.maliciousSuccessBeforeAction(),
                    firstTsStr,
                    row.logLines(),
                    row.processingTimeMs()
            ));
        }
        Files.write(file, lines);
    }

    private static void writeSummary(List<SummaryRow> rows, Path file) throws IOException {
        List<String> lines = new ArrayList<>();
        lines.add("scenario_id,config_id,policy,runs_count,collateral_rate_mean,collateral_rate_std,affected_users_mean,affected_users_std,attacker_after_action_mean,attacker_after_action_std,attacker_unblocked_after_action_mean,attacker_unblocked_after_action_std,detected_episodes,detection_delay_ms_mean,detection_delay_ms_std,missed_episodes,malicious_success_episodes");
        for (SummaryRow s : rows) {
            lines.add(String.format(
                    Locale.ROOT,
                    "%s,%s,%s,%d,%.6f,%s,%.4f,%s,%.4f,%s,%.4f,%s,%d,%s,%s,%d,%d",
                    s.scenarioId(),
                    s.configId(),
                    s.policyName(),
                    s.runsCount(),
                    s.collateralRateMean(),
                    formatOpt(s.collateralRateStd(), "%.6f"),
                    s.affectedUsersMean(),
                    formatOpt(s.affectedUsersStd(), "%.4f"),
                    s.attackerAfterActionMean(),
                    formatOpt(s.attackerAfterActionStd(), "%.4f"),
                    s.attackerUnblockedAfterActionMean(),
                    formatOpt(s.attackerUnblockedAfterActionStd(), "%.4f"),
                    s.detectedEpisodes(),
                    formatOpt(s.detectionDelayMsMean(), "%.2f"),
                    formatOpt(s.detectionDelayMsStd(), "%.2f"),
                    s.missedEpisodes(),
                    s.maliciousSuccessEpisodes()
            ));
        }
        Files.write(file, lines);
    }

    private static void writeConfusionMatrix(ConfusionMatrix matrix, Path file) throws IOException {
        List<String> lines = new ArrayList<>();
        lines.add("expected_class,pred_NORMAL,pred_CLEAR_ATTACK,pred_MIXED_IP,pred_COMPROMISE_RISK,precision,recall");
        for (ThreatClass expected : ThreatClass.values()) {
            lines.add(String.format(
                    Locale.ROOT,
                    "%s,%d,%d,%d,%d,%.6f,%.6f",
                    expected,
                    matrix.count(expected, ThreatClass.NORMAL),
                    matrix.count(expected, ThreatClass.CLEAR_ATTACK),
                    matrix.count(expected, ThreatClass.MIXED_IP),
                    matrix.count(expected, ThreatClass.COMPROMISE_RISK),
                    matrix.precision(expected),
                    matrix.recall(expected)
            ));
        }
        Files.write(file, lines);
    }

    private static String formatOpt(OptionalDouble value, String format) {
        return value.isPresent() ? String.format(Locale.ROOT, format, value.getAsDouble()) : "";
    }
}