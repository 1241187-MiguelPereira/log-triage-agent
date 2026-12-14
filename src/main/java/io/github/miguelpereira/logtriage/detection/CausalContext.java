package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;
import io.github.miguelpereira.logtriage.parser.FailureHitCounter;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;

public final class CausalContext {

    private static final Duration MAX_HISTORY = Duration.ofSeconds(3600);

    private final FailureHitCounter hitCounter = new FailureHitCounter();
    private Instant currentTime;
    private final Map<String, Instant> activeIpBlocks = new HashMap<>();
    private final Map<String, Instant> activeAccountLocks = new HashMap<>();
    private final Map<String, Deque<Instant>> ipFailureHitTimestamps = new HashMap<>();

    void advanceTo(AuthEvent event) {
        this.currentTime = event.timestamp();
        if (currentTime == null) {
            return;
        }

        activeIpBlocks.entrySet().removeIf(entry -> !currentTime.isBefore(entry.getValue()));
        activeAccountLocks.entrySet().removeIf(entry -> !currentTime.isBefore(entry.getValue()));

        if (event.sourceIp() != null && hitCounter.isFailureHit(event)) {
            Deque<Instant> hits = ipFailureHitTimestamps.computeIfAbsent(event.sourceIp(), k -> new ArrayDeque<>());
            hits.addLast(currentTime);
            Instant cutoff = currentTime.minus(MAX_HISTORY);
            while (!hits.isEmpty() && hits.peekFirst().isBefore(cutoff)) {
                hits.removeFirst();
            }
        }
    }

    void registerAction(PolicyAction action) {
        switch (action) {
            case PolicyAction.BlockIpAction block ->
                    activeIpBlocks.put(block.sourceIp(), block.expiresAt());
            case PolicyAction.UnblockIpAction unblock ->
                    activeIpBlocks.remove(unblock.sourceIp());
            case PolicyAction.LockAccountAction lock ->
                    activeAccountLocks.put(lock.username(), lock.expiresAt());
        }
    }

    public Instant currentTime() {
        return currentTime;
    }

    public boolean isFailureHit(AuthEvent event) {
        return hitCounter.isFailureHit(event);
    }

    public long ipFailureHitsInWindow(String sourceIp, Duration window) {
        if (sourceIp == null || currentTime == null) {
            return 0;
        }
        Deque<Instant> hits = ipFailureHitTimestamps.get(sourceIp);
        if (hits == null || hits.isEmpty()) {
            return 0;
        }
        Instant windowStart = currentTime.minus(window);
        long count = 0;
        for (Instant ts : hits) {
            if (!ts.isBefore(windowStart)) {
                count++;
            }
        }
        return count;
    }

    public boolean isIpBlocked(String sourceIp) {
        if (sourceIp == null || currentTime == null) {
            return false;
        }
        Instant expiresAt = activeIpBlocks.get(sourceIp);
        return expiresAt != null && currentTime.isBefore(expiresAt);
    }

    public boolean isAccountLocked(String username) {
        if (username == null || currentTime == null) {
            return false;
        }
        Instant expiresAt = activeAccountLocks.get(username);
        return expiresAt != null && currentTime.isBefore(expiresAt);
    }
}