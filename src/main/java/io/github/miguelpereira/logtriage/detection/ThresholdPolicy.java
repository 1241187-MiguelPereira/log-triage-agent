package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;

import java.time.Duration;
import java.util.List;
import java.util.Objects;

/** Políticas P1 (baseline fail2ban-style) e P1b (ajustada para CGNAT). */
public final class ThresholdPolicy implements DetectionPolicy {

    private final int maxRetry;
    private final Duration findTime;
    private final Duration banTime;

    public ThresholdPolicy(int maxRetry, Duration findTime, Duration banTime) {
        if (maxRetry <= 0) {
            throw new IllegalArgumentException("maxRetry must be positive");
        }
        this.maxRetry = maxRetry;
        this.findTime = Objects.requireNonNull(findTime, "findTime");
        this.banTime = Objects.requireNonNull(banTime, "banTime");
    }

    public static ThresholdPolicy p1() {
        return new ThresholdPolicy(5, Duration.ofSeconds(600), Duration.ofSeconds(600));
    }

    public static ThresholdPolicy p1b() {
        return new ThresholdPolicy(12, Duration.ofSeconds(600), Duration.ofSeconds(300));
    }

    @Override
    public StepOutcome evaluate(AuthEvent currentEvent, CausalContext context) {
        String sourceIp = currentEvent.sourceIp();
        if (sourceIp == null || !context.isFailureHit(currentEvent)) {
            return StepOutcome.normal();
        }

        long hits = context.ipFailureHitsInWindow(sourceIp, findTime);
        if (hits >= maxRetry) {
            if (context.isIpBlocked(sourceIp)) {
                return new StepOutcome(ThreatClass.CLEAR_ATTACK, List.of());
            }
            PolicyAction.BlockIpAction action = new PolicyAction.BlockIpAction(
                    currentEvent.timestamp(), sourceIp, banTime
            );
            return new StepOutcome(ThreatClass.CLEAR_ATTACK, List.of(action));
        }

        return StepOutcome.normal();
    }
}