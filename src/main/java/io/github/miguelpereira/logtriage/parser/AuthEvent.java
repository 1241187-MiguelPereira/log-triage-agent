package io.github.miguelpereira.logtriage.parser;

import java.time.Instant;
import java.util.Optional;

public record AuthEvent(
        Instant timestamp,
        int pid,
        EventType type,
        String username,
        boolean invalidUser,
        String sourceIp,
        Integer sourcePort,
        String detail,
        String rawLine
) {
    public Optional<Instant> timestampOptional() {
        return Optional.ofNullable(timestamp);
    }

    public Optional<ConnectionKey> connectionKey() {
        if (sourceIp == null || sourcePort == null || pid <= 0) {
            return Optional.empty();
        }
        return Optional.of(new ConnectionKey(sourceIp, sourcePort, pid));
    }
}