package io.github.miguelpereira.logtriage.parser;

import org.junit.jupiter.api.Test;


import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthLogParserSamplesIntegrationTest {

    private final AuthLogParser parser = new AuthLogParser();
    private final FailureHitCounter hitCounter = new FailureHitCounter();

    @Test
    void parsesAllRealSampleLogsWithoutUnknownEventsOrOrderViolations() throws IOException {
        Path samplesDir = locateSamplesDirectory();

        List<Path> logFiles;
        try (Stream<Path> paths = Files.list(samplesDir)) {
            logFiles = paths
                    .filter(Files::isRegularFile)
                    .filter(path -> path.getFileName().toString().endsWith(".log"))
                    .sorted(Comparator.comparing(path -> path.getFileName().toString()))
                    .toList();
        }

        assertFalse(logFiles.isEmpty(), "A pasta samples/ deve conter pelo menos um ficheiro .log");

        long totalFailureHits = 0;

        for (Path logFile : logFiles) {
            String fileName = logFile.getFileName().toString();
            List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
            List<AuthEvent> events = lines.stream()
                    .map(parser::parseLine)
                    .toList();

            assertFalse(events.isEmpty(), fileName + ": o ficheiro não deve estar vazio");

            // 1. Invariante por ficheiro: 0 eventos UNKNOWN (mostra a primeira linha desconhecida se falhar)
            List<AuthEvent> unknownEvents = events.stream()
                    .filter(event -> event.type() == EventType.UNKNOWN)
                    .toList();
            assertEquals(0, unknownEvents.size(), () ->
                    fileName + " contém linhas UNKNOWN. Primeira linha não reconhecida: "
                            + unknownEvents.get(0).rawLine());

            // 2. Invariante por ficheiro: timestamps válidos e ordem cronológica não decrescente
            Instant previousTimestamp = null;
            for (AuthEvent event : events) {
                assertNotNull(event.timestamp(), fileName + ": evento sem timestamp -> " + event.rawLine());
                if (previousTimestamp != null) {
                    assertFalse(event.timestamp().isBefore(previousTimestamp),
                            fileName + ": violação de ordem temporal em -> " + event.rawLine());
                }
                previousTimestamp = event.timestamp();
            }

            totalFailureHits += hitCounter.countHits(events);
        }

        // 3. Invariante agregado na pasta: prova que o parser deteta falhas reais
        assertTrue(totalFailureHits > 0,
                "A pasta samples/ deve conter pelo menos um hit de falha detetado no total");
    }

    private Path locateSamplesDirectory() {
        Path current = Path.of("").toAbsolutePath().normalize();
        for (int depth = 0; depth < 5 && current != null; depth++) {
            Path candidate = current.resolve("samples");
            if (Files.isDirectory(candidate)) {
                return candidate;
            }
            current = current.getParent();
        }
        throw new IllegalStateException("Não foi possível localizar a pasta samples/ a partir de "
                + Path.of("").toAbsolutePath());
    }
}