package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;
import io.github.miguelpereira.logtriage.parser.EventType;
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
    private final Map<String, Deque<Instant>> accountFailureHitTimestamps = new HashMap<>();
    private final Map<String, Map<String, Deque<Instant>>> ipValidLoginsByAccount = new HashMap<>();

    void advanceTo(AuthEvent event) {
        this.currentTime = event.timestamp();
        if (currentTime == null) {
            return;
        }

        activeIpBlocks.entrySet().removeIf(entry -> !currentTime.isBefore(entry.getValue()));
        activeAccountLocks.entrySet().removeIf(entry -> !currentTime.isBefore(entry.getValue()));

        if (hitCounter.isFailureHit(event)) {
            if (event.sourceIp() != null) {
                recordTimestamp(ipFailureHitTimestamps, event.sourceIp(), currentTime);
            }
            if (event.username() != null) {
                recordTimestamp(accountFailureHitTimestamps, event.username(), currentTime);
            }
        }

        if (isSuccessfulLogin(event.type()) && event.sourceIp() != null && event.username() != null) {
            Map<String, Deque<Instant>> byAccount = ipValidLoginsByAccount.computeIfAbsent(
                    event.sourceIp(), k -> new HashMap<>()
            );
            recordTimestamp(byAccount, event.username(), currentTime);
        }
    }

    private void recordTimestamp(Map<String, Deque<Instant>> index, String key, Instant ts) {
        Deque<Instant> queue = index.computeIfAbsent(key, k -> new ArrayDeque<>());
        queue.addLast(ts);
        pruneOlderThanMaxHistory(queue);
    }

    private void pruneOlderThanMaxHistory(Deque<Instant> queue) {
        Instant cutoff = currentTime.minus(MAX_HISTORY);
        while (!queue.isEmpty() && queue.peekFirst().isBefore(cutoff)) {
            queue.removeFirst();
        }
    }

    private boolean isSuccessfulLogin(EventType type) {
        return type == EventType.ACCEPTED_PASSWORD || type == EventType.ACCEPTED_PUBLICKEY;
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
        return countInWindow(ipFailureHitTimestamps.get(sourceIp), window);
    }

    public long accountFailureHitsInWindow(String username, Duration window) {
        return countInWindow(accountFailureHitTimestamps.get(username), window);
    }

    public boolean hasValidLoginOnAccountFromIp(String sourceIp, String username, Duration window) {
        if (sourceIp == null || username == null || currentTime == null) {
            return false;
        }
        Map<String, Deque<Instant>> byAccount = ipValidLoginsByAccount.get(sourceIp);
        if (byAccount == null) {
            return false;
        }
        return countInWindow(byAccount.get(username), window) > 0;
    }

    public boolean hasCleanValidLoginOnDistinctAccount(
            String sourceIp,
            Duration validWindow,
            Duration failureWindow,
            int compromiseFailureThreshold
    ) {
        if (sourceIp == null || currentTime == null) {
            return false;
        }
        Map<String, Deque<Instant>> byAccount = ipValidLoginsByAccount.get(sourceIp);
        if (byAccount == null || byAccount.isEmpty()) {
            return false;
        }
        long totalIpFailures = ipFailureHitsInWindow(sourceIp, failureWindow);
        for (Map.Entry<String, Deque<Instant>> entry : byAccount.entrySet()) {
            String validAccount = entry.getKey();
            long validAccountFailures = accountFailureHitsInWindow(validAccount, failureWindow);
            long otherAccountsFailures = totalIpFailures - validAccountFailures;

            if (countInWindow(entry.getValue(), validWindow) > 0
                    && validAccountFailures < compromiseFailureThreshold
                    && otherAccountsFailures > 0) {
                return true;
            }
        }
        return false;
    }

    private long countInWindow(Deque<Instant> timestamps, Duration window) {
        if (timestamps == null || timestamps.isEmpty() || currentTime == null) {
            return 0;
        }
        Instant windowStart = currentTime.minus(window);
        long count = 0;
        for (Instant ts : timestamps) {
            if (!ts.isBefore(windowStart) && !ts.isAfter(currentTime)) {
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