package io.github.miguelpereira.logtriage.runner;

import java.nio.file.Path;

public final class ExperimentCli {

    private ExperimentCli() {
    }

    public static void main(String[] args) throws Exception {
        Path resultsDir = args.length >= 1 ? Path.of(args[0]) : Path.of("results");
        Path outputDir = args.length >= 2 ? Path.of(args[1]) : Path.of("reports");

        ExperimentReport report = new ExperimentRunner().runAll(resultsDir);
        CsvReportWriter.writeAll(report, outputDir);

        System.out.printf("Processed %d policy evaluations across %s -> %s%n",
                report.runRows().size(), resultsDir, outputDir);
    }
}
