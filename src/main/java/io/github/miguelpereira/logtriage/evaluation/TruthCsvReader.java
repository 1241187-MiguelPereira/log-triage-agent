package io.github.miguelpereira.logtriage.evaluation;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class TruthCsvReader {

    private TruthCsvReader() {
    }

    public static List<TruthRecord> read(Path csvPath) throws IOException {
        return parseLines(Files.readAllLines(csvPath));
    }

    public static List<TruthRecord> parseLines(List<String> lines) {
        List<TruthRecord> records = new ArrayList<>();
        for (String rawLine : lines) {
            if (rawLine == null || rawLine.isBlank()) {
                continue;
            }
            String line = rawLine.trim();
            if (line.startsWith("timestamp,")) {
                continue;
            }
            String[] cols = line.split(",", -1);
            if (cols.length < 10) {
                throw new IllegalArgumentException("Invalid truth.csv row (expected 10 columns): " + rawLine);
            }
            Instant ts = OffsetDateTime.parse(cols[0].trim()).toInstant();
            ActorType actorType = ActorType.valueOf(cols[2].trim().toUpperCase(Locale.ROOT));
            int promptAttempts = cols[9].trim().isEmpty() ? 0 : Integer.parseInt(cols[9].trim());

            records.add(new TruthRecord(
                    ts,
                    cols[1].trim(),
                    actorType,
                    cols[3].trim(),
                    cols[4].trim(),
                    cols[5].trim(),
                    cols[6].trim(),
                    cols[7].trim(),
                    cols[8].trim(),
                    promptAttempts
            ));
        }
        return List.copyOf(records);
    }
}
