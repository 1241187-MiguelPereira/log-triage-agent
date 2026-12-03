package io.github.miguelpereira.logtriage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Ponto de entrada: java -jar log-triage-agent.jar <auth.log> */
public final class App {

    private App() { }

    public static void main(String[] args) throws IOException {
        if (args.length != 1) {
            System.err.println("Usage: java -jar log-triage-agent.jar <auth.log>");
            System.exit(2);
        }
        Path file = Path.of(args[0]);
        System.out.println("Read " + countLines(file) + " lines from " + file);
    }

    /** Conta as linhas de um ficheiro (primeira peça testável do projeto). */
    static long countLines(Path file) throws IOException {
        try (var lines = Files.lines(file)) {
            return lines.count();
        }
    }
}
