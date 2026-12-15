package io.github.miguelpereira.logtriage.detection;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

public sealed interface PolicyAction
        permits PolicyAction.BlockIpAction,
        PolicyAction.UnblockIpAction,
        PolicyAction.LockAccountAction {

    Instant timestamp();

    record BlockIpAction(Instant timestamp, String sourceIp, Duration duration) implements PolicyAction {
        public BlockIpAction {
            Objects.requireNonNull(timestamp, "timestamp");
            if (sourceIp == null || sourceIp.isBlank()) {
                throw new IllegalArgumentException("sourceIp must not be blank");
            }
            Objects.requireNonNull(duration, "duration");
            if (duration.isNegative() || duration.isZero()) {
                throw new IllegalArgumentException("duration must be positive");
            }
        }

        public Instant expiresAt() {
            return timestamp.plus(duration);
        }
    }

    record UnblockIpAction(Instant timestamp, String sourceIp, String reason) implements PolicyAction {
        public UnblockIpAction {
            Objects.requireNonNull(timestamp, "timestamp");
            if (sourceIp == null || sourceIp.isBlank()) {
                throw new IllegalArgumentException("sourceIp must not be blank");
            }
            if (reason == null || reason.isBlank()) {
                throw new IllegalArgumentException("reason must not be blank");
            }
        }
    }

    record LockAccountAction(Instant timestamp, String username, Duration duration) implements PolicyAction {
        public LockAccountAction {
            Objects.requireNonNull(timestamp, "timestamp");
            if (username == null || username.isBlank()) {
                throw new IllegalArgumentException("username must not be blank");
            }
            Objects.requireNonNull(duration, "duration");
            if (duration.isNegative() || duration.isZero()) {
                throw new IllegalArgumentException("duration must be positive");
            }
        }

        public Instant expiresAt() {
            return timestamp.plus(duration);
        }
    }
}