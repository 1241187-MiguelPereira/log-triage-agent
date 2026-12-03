package io.github.miguelpereira.logtriage;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AppTest {

    @Test
    void countsTheLinesOfAFile(@TempDir Path dir) throws IOException {
        Path log = dir.resolve("test.log");
        Files.writeString(log, "line one\nline two\nline three\n");

        assertEquals(3, App.countLines(log));
    }

    @Test
    void emptyFileHasZeroLines(@TempDir Path dir) throws IOException {
        Path log = dir.resolve("empty.log");
        Files.writeString(log, "");

        assertEquals(0, App.countLines(log));
    }
}
