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
            Objects.requireNonNull(sourceIp, "sourceIp");
            Objects.requireNonNull(duration, "duration");
        }

        public Instant expiresAt() {
            return timestamp.plus(duration);
        }
    }

    record UnblockIpAction(Instant timestamp, String sourceIp, String reason) implements PolicyAction {
        public UnblockIpAction {
            Objects.requireNonNull(timestamp, "timestamp");
            Objects.requireNonNull(sourceIp, "sourceIp");
            Objects.requireNonNull(reason, "reason");
        }
    }

    record LockAccountAction(Instant timestamp, String username, Duration duration) implements PolicyAction {
        public LockAccountAction {
            Objects.requireNonNull(timestamp, "timestamp");
            Objects.requireNonNull(username, "username");
            Objects.requireNonNull(duration, "duration");
        }

        public Instant expiresAt() {
            return timestamp.plus(duration);
        }
    }
}