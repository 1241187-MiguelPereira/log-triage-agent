package io.github.miguelpereira.logtriage.runner;

import io.github.miguelpereira.logtriage.evaluation.ConfusionMatrix;

import java.util.List;

public record ExperimentReport(
        List<RunRow> runRows,
        List<SummaryRow> summaryRows,
        ConfusionMatrix p2ConfusionMatrix
) {
    public ExperimentReport {
        runRows = List.copyOf(runRows);
        summaryRows = List.copyOf(summaryRows);
    }
}

