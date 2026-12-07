package io.github.miguelpereira.logtriage.parser;

import java.util.List;

public final class FailureHitCounter {

    public boolean isFailureHit(AuthEvent event) {
        if (event == null || event.type() == null) {
            return false;
        }
        return switch (event.type()) {
            case FAILED_PASSWORD,
                 FAILED_OTHER_AUTH,
                 INVALID_USER,
                 MAX_AUTH_ATTEMPTS_EXCEEDED -> true;

            case FAILED_PUBLICKEY,
                 ACCEPTED_PASSWORD,
                 ACCEPTED_PUBLICKEY,
                 RECEIVED_DISCONNECT,
                 DISCONNECTING_TOO_MANY_FAILURES,
                 CONNECTION_CLOSED,
                 DISCONNECTED,
                 PAM_AUTH_FAILURE,
                 PAM_INFO,
                 SERVER_LIFECYCLE,
                 UNKNOWN -> false;
        };
    }

    public long countHits(List<AuthEvent> events) {
        return events.stream()
                .filter(this::isFailureHit)
                .count();
    }
}