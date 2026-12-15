package io.github.miguelpereira.logtriage.runner;

import io.github.miguelpereira.logtriage.detection.*;
import io.github.miguelpereira.logtriage.evaluation.ConfusionMatrix;
import io.github.miguelpereira.logtriage.evaluation.RunEvaluator;
import io.github.miguelpereira.logtriage.evaluation.RunMetrics;
import io.github.miguelpereira.logtriage.evaluation.TruthCsvReader;
import io.github.miguelpereira.logtriage.evaluation.TruthRecord;
import io.github.miguelpereira.logtriage.parser.AuthEvent;
import io.github.miguelpereira.logtriage.parser.AuthLogParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

public final class ExperimentRunner {

    private static final Pattern METADATA_CONFIG_ID = Pattern.compile("\"config_id\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern METADATA_THREADS = Pattern.compile("\"(?:threads|concurrency)\"\\s*:\\s*(\\d+)");
    private static final Pattern RUN_DIR_PREFIX = Pattern.compile("^(.+)-run\\d+$");

    private final AuthLogParser parser = new AuthLogParser();
    private final CausalReplayEngine engine = new CausalReplayEngine();
    private final RunEvaluator evaluator = new RunEvaluator();

    public ExperimentReport runAll(Path resultsRootDir) throws IOException {
        Objects.requireNonNull(resultsRootDir, "resultsRootDir");
        if (!Files.isDirectory(resultsRootDir)) {
            throw new IllegalArgumentException("Results directory does not exist: " + resultsRootDir);
        }

        List<Path> runDirs;
        try (Stream<Path> stream = Files.list(resultsRootDir)) {
            runDirs = stream
                    .filter(Files::isDirectory)
                    .filter(dir -> Files.exists(dir.resolve("auth.log")) && Files.exists(dir.resolve("truth.csv")))
                    .sorted(Comparator.comparing(dir -> dir.getFileName().toString()))
                    .toList();
        }

        Map<String, DetectionPolicy> policies = new LinkedHashMap<>();
        policies.put("P0", new NoOpPolicy());
        policies.put("P1", ThresholdPolicy.p1());
        policies.put("P1b", ThresholdPolicy.p1b());
        policies.put("P2", new BehaviouralPolicy());

        List<RunRow> allRows = new ArrayList<>();
        ConfusionMatrix p2Matrix = new ConfusionMatrix();

        for (Path runDir : runDirs) {
            String runId = runDir.getFileName().toString();
            List<String> rawLines = Files.readAllLines(runDir.resolve("auth.log"));
            List<TruthRecord> truthRecords = TruthCsvReader.read(runDir.resolve("truth.csv"));
            String scenarioId = truthRecords.stream()
                    .map(TruthRecord::scenarioId)
                    .filter(Objects::nonNull)
                    .findFirst()
                    .orElse("UNKNOWN");
            String configId = resolveConfigId(runDir, runId, scenarioId);

            for (Map.Entry<String, DetectionPolicy> entry : policies.entrySet()) {
                String policyName = entry.getKey();
                DetectionPolicy policy = entry.getValue();

                long startNanos = System.nanoTime();
                List<AuthEvent> events = rawLines.stream()
                        .map(parser::parseLine)
                        .toList();
                ReplayResult replayResult = engine.replay(events, policy);
                long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;

                RunMetrics metrics = evaluator.evaluate(truthRecords, replayResult);
                Optional<Instant> firstActionTs = metrics.firstRelevantActionTimestamp()
                        .or(() -> replayResult.actions().stream()
                                .filter(a -> a instanceof PolicyAction.BlockIpAction || a instanceof PolicyAction.LockAccountAction)
                                .map(PolicyAction::timestamp)
                                .min(Instant::compareTo));

                allRows.add(new RunRow(
                        runId,
                        configId,
                        policyName,
                        rawLines.size(),
                        elapsedMs,
                        firstActionTs,
                        metrics
                ));

                if ("P2".equals(policyName)) {
                    p2Matrix.record(metrics.expectedClass(), metrics.predictedClass());
                }
            }
        }

        List<SummaryRow> summaries = aggregateSummaries(allRows);
        return new ExperimentReport(allRows, summaries, p2Matrix);
    }

    private String resolveConfigId(Path runDir, String runId, String scenarioId) throws IOException {
        Path metadataFile = runDir.resolve("run-metadata.json");
        if (Files.exists(metadataFile)) {
            String json = Files.readString(metadataFile);
            Matcher cfgMatcher = METADATA_CONFIG_ID.matcher(json);
            if (cfgMatcher.find()) {
                return cfgMatcher.group(1);
            }
            Matcher threadsMatcher = METADATA_THREADS.matcher(json);
            if (threadsMatcher.find()) {
                return scenarioId + "-t" + threadsMatcher.group(1);
            }
        }
        Matcher dirMatcher = RUN_DIR_PREFIX.matcher(runId);
        if (dirMatcher.matches()) {
            return dirMatcher.group(1);
        }
        return scenarioId;
    }

    private List<SummaryRow> aggregateSummaries(List<RunRow> rows) {
        Map<String, List<RunRow>> grouped = new LinkedHashMap<>();
        for (RunRow row : rows) {
            String key = row.configId() + "|" + row.policyName();
            grouped.computeIfAbsent(key, k -> new ArrayList<>()).add(row);
        }

        List<SummaryRow> summaries = new ArrayList<>();
        for (List<RunRow> group : grouped.values()) {
            RunRow first = group.get(0);
            String scenarioId = first.metrics().scenarioId();
            String configId = first.configId();
            String policyName = first.policyName();

            double[] collateralRates = group.stream()
                    .mapToDouble(r -> r.metrics().collateralDamageRate()).toArray();
            double[] affectedUsers = group.stream()
                    .mapToDouble(r -> r.metrics().distinctBenignUsersAffected()).toArray();
            double[] attackerAfter = group.stream()
                    .mapToDouble(r -> r.metrics().attackerAttemptsAfterFirstAction()).toArray();
            double[] attackerUnblockedAfter = group.stream()
                    .mapToDouble(r -> r.metrics().attackerAttemptsUnblockedAfterAction()).toArray();
            double[] delaysMs = group.stream()
                    .flatMap(r -> r.metrics().detectionDelay().stream())
                    .mapToDouble(d -> (double) d.toMillis())
                    .toArray();

            int missed = (int) group.stream().filter(r -> r.metrics().episodeMissed()).count();
            int maliciousSuccess = (int) group.stream().filter(r -> r.metrics().maliciousSuccessBeforeAction()).count();

            summaries.add(new SummaryRow(
                    scenarioId,
                    configId,
                    policyName,
                    group.size(),
                    mean(collateralRates),
                    optionalSampleStd(collateralRates),
                    mean(affectedUsers),
                    optionalSampleStd(affectedUsers),
                    mean(attackerAfter),
                    optionalSampleStd(attackerAfter),
                    mean(attackerUnblockedAfter),
                    optionalSampleStd(attackerUnblockedAfter),
                    delaysMs.length,
                    optionalMean(delaysMs),
                    optionalSampleStd(delaysMs),
                    missed,
                    maliciousSuccess
            ));
        }
        return summaries;
    }

    private double mean(double[] values) {
        if (values.length == 0) {
            return 0.0;
        }
        double sum = 0.0;
        for (double v : values) {
            sum += v;
        }
        return sum / values.length;
    }

    private OptionalDouble optionalMean(double[] values) {
        return values.length == 0 ? OptionalDouble.empty() : OptionalDouble.of(mean(values));
    }

    private OptionalDouble optionalSampleStd(double[] values) {
        if (values.length <= 1) {
            return OptionalDouble.empty();
        }
        double avg = mean(values);
        double sqDiffSum = 0.0;
        for (double v : values) {
            double diff = v - avg;
            sqDiffSum += diff * diff;
        }
        return OptionalDouble.of(Math.sqrt(sqDiffSum / (values.length - 1)));
    }
}