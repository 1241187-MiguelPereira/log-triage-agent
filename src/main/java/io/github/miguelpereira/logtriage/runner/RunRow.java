package io.github.miguelpereira.logtriage.runner;

import io.github.miguelpereira.logtriage.evaluation.RunMetrics;

import java.time.Instant;
import java.util.Optional;

public record RunRow(
        String runId,
        String configId,
        String policyName,
        int logLines,
        long processingTimeMs,
        Optional<Instant> firstActionTimestamp,
        RunMetrics metrics
) {
}