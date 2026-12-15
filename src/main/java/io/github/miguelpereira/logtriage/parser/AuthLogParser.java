package io.github.miguelpereira.logtriage.parser;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.Optional;

public final class AuthLogParser {

    // Group 1: timestamp ISO-8601 | Group 2: PID do sshd | Group 3: rest of the message
    private static final Pattern SYSLOG_HEADER = Pattern.compile(
            "^(\\S+)\\s+\\S+\\s+sshd\\[(\\d+)\\]:\\s+(.*)$"
    );

    private static final Pattern TERMINATING_SIGNAL = Pattern.compile(
            "^Received signal \\d+; terminating\\.$"
    );
    // 1 family : Autentication failures
    private static final Pattern FAILED_PASSWORD_EXISTING = Pattern.compile(
            "^Failed password for (\\S+) from (\\S+) port (\\d+) ssh2$"
    );
    private static final Pattern FAILED_PASSWORD_INVALID = Pattern.compile(
            "^Failed password for invalid user (\\S+) from (\\S+) port (\\d+) ssh2$"
    );

    private static final Pattern FAILED_PUBLICKEY_EXISTING = Pattern.compile(
            "^Failed publickey for (\\S+) from (\\S+) port (\\d+) ssh2(?:: .+)?$"
    );
    private static final Pattern FAILED_PUBLICKEY_INVALID = Pattern.compile(
            "^Failed publickey for invalid user (\\S+) from (\\S+) port (\\d+) ssh2(?:: .+)?$"
    );

    private static final Pattern FAILED_OTHER_EXISTING = Pattern.compile(
            "^Failed \\S+ for (\\S+) from (\\S+) port (\\d+) ssh2(?:: .+)?$"
    );
    private static final Pattern FAILED_OTHER_INVALID = Pattern.compile(
            "^Failed \\S+ for invalid user (\\S+) from (\\S+) port (\\d+) ssh2(?:: .+)?$"
    );

    private static final Pattern INVALID_USER_NOTICE = Pattern.compile(
            "^Invalid user (\\S+) from (\\S+) port (\\d+)$"
    );

    private static final Pattern MAX_AUTH_EXISTING = Pattern.compile(
            "^error: maximum authentication attempts exceeded for (\\S+) from (\\S+) port (\\d+) ssh2(?: \\[preauth\\])?$"
    );
    private static final Pattern MAX_AUTH_INVALID = Pattern.compile(
            "^error: maximum authentication attempts exceeded for invalid user (\\S+) from (\\S+) port (\\d+) ssh2(?: \\[preauth\\])?$"
    );
    // Family 3, success authentication (Group 1 = user | Group 2 = IP | Group 3 = port)
    private static final Pattern ACCEPTED_PASSWORD = Pattern.compile(
            "^Accepted password for (\\S+) from (\\S+) port (\\d+) ssh2$"
    );
    private static final Pattern ACCEPTED_PUBLICKEY = Pattern.compile(
            "^Accepted publickey for (\\S+) from (\\S+) port (\\d+) ssh2(?:: .+)?$"
    );
    // Family 4: Desconexões (Group 1 = user [?] | IP | port | detail)
    private static final Pattern RECEIVED_DISCONNECT = Pattern.compile(
            "^Received disconnect from (\\S+) port (\\d+):\\s*(.+)$"
    );

    private static final Pattern DISCONNECTING_TOO_MANY_USER = Pattern.compile(
            "^Disconnecting (?:authenticating )?user (\\S+) (\\S+) port (\\d+): (Too many authentication failures(?: \\[preauth\\])?)$"
    );
    private static final Pattern DISCONNECTING_TOO_MANY_INVALID = Pattern.compile(
            "^Disconnecting invalid user (\\S+) (\\S+) port (\\d+): (Too many authentication failures(?: \\[preauth\\])?)$"
    );

    private static final Pattern CONNECTION_CLOSED_USER = Pattern.compile(
            "^Connection closed by (?:authenticating )?user (\\S+) (\\S+) port (\\d+)(?: (\\[preauth\\]))?$"
    );
    private static final Pattern CONNECTION_CLOSED_INVALID = Pattern.compile(
            "^Connection closed by invalid user (\\S+) (\\S+) port (\\d+)(?: (\\[preauth\\]))?$"
    );
    private static final Pattern CONNECTION_CLOSED_ANON = Pattern.compile(
            "^Connection closed by (\\S+) port (\\d+)(?: (\\[preauth\\]))?$"
    );

    private static final Pattern DISCONNECTED_USER = Pattern.compile(
            "^Disconnected from (?:authenticating )?user (\\S+) (\\S+) port (\\d+)(?: (\\[preauth\\]))?$"
    );
    private static final Pattern DISCONNECTED_INVALID = Pattern.compile(
            "^Disconnected from invalid user (\\S+) (\\S+) port (\\d+)(?: (\\[preauth\\]))?$"
    );
    private static final Pattern DISCONNECTED_ANON = Pattern.compile(
            "^Disconnected from (\\S+) port (\\d+)(?: (\\[preauth\\]))?$"
    );

    // Family 5: PAM (no TCP port)
    private static final Pattern PAM_MODULE_MESSAGE = Pattern.compile(
            "^pam_\\w+\\(sshd:[^)]+\\):\\s+(.*)$"
    );
    private static final Pattern PAM_SUMMARY_NOTICE = Pattern.compile(
            "^PAM (?:\\d+ more authentication failures?;.*|service\\(sshd\\) .*)$"
    );
    private static final Pattern PAM_RHOST = Pattern.compile(
            "(?:^|\\s)rhost=(\\S+)"
    );
    private static final Pattern PAM_KV_USER = Pattern.compile(
            "(?:^|\\s)user=(\\S+)"
    );
    private static final Pattern PAM_SESSION_USER = Pattern.compile(
            "^session (?:opened|closed) for user ([^\\s(]+)"
    );
    public AuthEvent parseLine(String line) {
        if (line == null || line.isBlank()) {
            return unknown(line);
        }
        String cleanLine = line.stripTrailing();
        Matcher headerMatcher = SYSLOG_HEADER.matcher(cleanLine);
        if (!headerMatcher.matches()) {
            return unknown(line);
        }

        Instant timestamp = parseTimestamp(headerMatcher.group(1));
        if (timestamp == null) {
            return unknown(line);
        }

        int pid = parsePositiveInt(headerMatcher.group(2));
        if (pid <= 0) {
            return unknown(line);
        }
        String message = headerMatcher.group(3);

        return classifyMessage(timestamp, pid, message, line);
    }

    private AuthEvent classifyMessage(Instant timestamp, int pid, String message, String rawLine) {
        Optional<AuthEvent> failure = tryParseFailure(timestamp, pid, message, rawLine);
        if (failure.isPresent()) {
            return failure.get();
        }

        Optional<AuthEvent> success = tryParseSuccess(timestamp, pid, message, rawLine);
        if (success.isPresent()) {
            return success.get();
        }
        Optional<AuthEvent> disconnect = tryParseDisconnect(timestamp, pid, message, rawLine);
        if (disconnect.isPresent()) {
            return disconnect.get();
        }

        Optional<AuthEvent> pam = tryParsePam(timestamp, pid, message, rawLine);
        if (pam.isPresent()) {
            return pam.get();
        }
        Optional<AuthEvent> lifecycle = tryParseLifecycle(timestamp, pid, message, rawLine);
        if (lifecycle.isPresent()) {
            return lifecycle.get();
        }

        return unknown(rawLine);
    }
    private Optional<AuthEvent> tryParseFailure(Instant timestamp, int pid, String message, String rawLine) {
        // 1. Failed password (existente e inválido)
        Matcher m = FAILED_PASSWORD_EXISTING.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.FAILED_PASSWORD, m, false, rawLine));
        }
        m = FAILED_PASSWORD_INVALID.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.FAILED_PASSWORD, m, true, rawLine));
        }

        // 2. Failed publickey (avaliado ANTES de FAILED_OTHER para contar 0 hits)
        m = FAILED_PUBLICKEY_EXISTING.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.FAILED_PUBLICKEY, m, false, rawLine));
        }
        m = FAILED_PUBLICKEY_INVALID.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.FAILED_PUBLICKEY, m, true, rawLine));
        }

        // 3. Outros métodos Failed <método> (ex.: keyboard-interactive/pam -> +1 hit)
        m = FAILED_OTHER_EXISTING.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.FAILED_OTHER_AUTH, m, false, rawLine));
        }
        m = FAILED_OTHER_INVALID.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.FAILED_OTHER_AUTH, m, true, rawLine));
        }

        // 4. Aviso de utilizador inexistente ("Invalid user X from IP port N")
        m = INVALID_USER_NOTICE.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.INVALID_USER, m, true, rawLine));
        }

        // 5. Excesso de tentativas por ligação ("error: maximum authentication attempts exceeded...")
        m = MAX_AUTH_EXISTING.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.MAX_AUTH_ATTEMPTS_EXCEEDED, m, false, rawLine));
        }
        m = MAX_AUTH_INVALID.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.MAX_AUTH_ATTEMPTS_EXCEEDED, m, true, rawLine));
        }

        return Optional.empty();
    }
    private Optional<AuthEvent> tryParseSuccess(Instant timestamp, int pid, String message, String rawLine) {
        Matcher m = ACCEPTED_PASSWORD.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.ACCEPTED_PASSWORD, m, false, rawLine));
        }

        m = ACCEPTED_PUBLICKEY.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserConnectionEvent(timestamp, pid, EventType.ACCEPTED_PUBLICKEY, m, false, rawLine));
        }

        return Optional.empty();
    }
    private Optional<AuthEvent> tryParseDisconnect(Instant timestamp, int pid, String message, String rawLine) {
        // 1. Received disconnect (sem utilizador, motivo em detail)
        Matcher m = RECEIVED_DISCONNECT.matcher(message);
        if (m.matches()) {
            return Optional.of(buildAnonymousDisconnectEvent(timestamp, pid, EventType.RECEIVED_DISCONNECT, m, rawLine));
        }

        // 2. Disconnecting: Too many authentication failures
        m = DISCONNECTING_TOO_MANY_USER.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserDisconnectEvent(timestamp, pid, EventType.DISCONNECTING_TOO_MANY_FAILURES, m, false, rawLine));
        }
        m = DISCONNECTING_TOO_MANY_INVALID.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserDisconnectEvent(timestamp, pid, EventType.DISCONNECTING_TOO_MANY_FAILURES, m, true, rawLine));
        }

        // 3. Connection closed (utilizador existente, inválido ou anónimo)
        m = CONNECTION_CLOSED_USER.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserDisconnectEvent(timestamp, pid, EventType.CONNECTION_CLOSED, m, false, rawLine));
        }
        m = CONNECTION_CLOSED_INVALID.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserDisconnectEvent(timestamp, pid, EventType.CONNECTION_CLOSED, m, true, rawLine));
        }
        m = CONNECTION_CLOSED_ANON.matcher(message);
        if (m.matches()) {
            return Optional.of(buildAnonymousDisconnectEvent(timestamp, pid, EventType.CONNECTION_CLOSED, m, rawLine));
        }

        // 4. Disconnected (sessão autenticada, inválido ou anónimo)
        m = DISCONNECTED_USER.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserDisconnectEvent(timestamp, pid, EventType.DISCONNECTED, m, false, rawLine));
        }
        m = DISCONNECTED_INVALID.matcher(message);
        if (m.matches()) {
            return Optional.of(buildUserDisconnectEvent(timestamp, pid, EventType.DISCONNECTED, m, true, rawLine));
        }
        m = DISCONNECTED_ANON.matcher(message);
        if (m.matches()) {
            return Optional.of(buildAnonymousDisconnectEvent(timestamp, pid, EventType.DISCONNECTED, m, rawLine));
        }

        return Optional.empty();
    }

    private Optional<AuthEvent> tryParsePam(Instant timestamp, int pid, String message, String rawLine) {
        Matcher unixMatcher = PAM_MODULE_MESSAGE.matcher(message);
        if (unixMatcher.matches()) {
            String detail = unixMatcher.group(1);
            EventType type = detail.startsWith("authentication failure")
                    ? EventType.PAM_AUTH_FAILURE
                    : EventType.PAM_INFO;

            return Optional.of(new AuthEvent(
                    timestamp,
                    pid,
                    type,
                    extractPamUsername(detail),
                    false,
                    extractFirstGroup(PAM_RHOST, detail),
                    null,
                    detail,
                    rawLine
            ));
        }

        if (PAM_SUMMARY_NOTICE.matcher(message).matches()) {
            return Optional.of(new AuthEvent(
                    timestamp,
                    pid,
                    EventType.PAM_INFO,
                    extractPamUsername(message),
                    false,
                    extractFirstGroup(PAM_RHOST, message),
                    null,
                    message,
                    rawLine
            ));
        }

        return Optional.empty();
    }

    private Optional<AuthEvent> tryParseLifecycle(Instant timestamp, int pid, String message, String rawLine) {
        if (message.startsWith("Server listening on ")
                || TERMINATING_SIGNAL.matcher(message).matches()) {
            return Optional.of(new AuthEvent(
                    timestamp, pid, EventType.SERVER_LIFECYCLE,
                    null, false, null, null, null, rawLine
            ));
        }
        return Optional.empty();
    }

    private AuthEvent buildUserConnectionEvent(
            Instant timestamp,
            int pid,
            EventType type,
            Matcher matcher,
            boolean invalidUser,
            String rawLine
    ) {
        String username = matcher.group(1);
        String sourceIp = matcher.group(2);
        int sourcePort = parseTcpPort(matcher.group(3));
        if (sourcePort < 0) {
            return unknown(rawLine);
        }

        return new AuthEvent(
                timestamp,
                pid,
                type,
                username,
                invalidUser,
                sourceIp,
                sourcePort,
                null,
                rawLine
        );
    }
    private AuthEvent buildUserDisconnectEvent(
            Instant timestamp,
            int pid,
            EventType type,
            Matcher matcher,
            boolean invalidUser,
            String rawLine
    ) {
        int sourcePort = parseTcpPort(matcher.group(3));
        if (sourcePort < 0) {
            return unknown(rawLine);
        }

        return new AuthEvent(
                timestamp,
                pid,
                type,
                matcher.group(1),
                invalidUser,
                matcher.group(2),
                sourcePort,
                matcher.group(4),
                rawLine
        );
    }

    private AuthEvent buildAnonymousDisconnectEvent(
            Instant timestamp,
            int pid,
            EventType type,
            Matcher matcher,
            String rawLine
    ) {
        int sourcePort = parseTcpPort(matcher.group(2));
        if (sourcePort < 0) {
            return unknown(rawLine);
        }

        return new AuthEvent(
                timestamp,
                pid,
                type,
                null,
                false,
                matcher.group(1),
                sourcePort,
                matcher.group(3),
                rawLine
        );
    }

    private int parsePositiveInt(String raw) {
        try {
            int value = Integer.parseInt(raw);
            return value > 0 ? value : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private int parseTcpPort(String raw) {
        int port = parsePositiveInt(raw);
        return (port >= 1 && port <= 65535) ? port : -1;
    }

    private String extractPamUsername(String text) {
        String kvUser = extractFirstGroup(PAM_KV_USER, text);
        if (kvUser != null) {
            return kvUser;
        }
        return extractFirstGroup(PAM_SESSION_USER, text);
    }

    private String extractFirstGroup(Pattern pattern, String text) {
        Matcher matcher = pattern.matcher(text);
        return matcher.find() ? matcher.group(1) : null;
    }

    private Instant parseTimestamp(String rawTimestamp) {
        try {
            return OffsetDateTime.parse(rawTimestamp).toInstant();
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private AuthEvent unknown(String rawLine) {
        return new AuthEvent(
                null,
                -1,
                EventType.UNKNOWN,
                null,
                false,
                null,
                null,
                null,
                rawLine
        );
    }
}