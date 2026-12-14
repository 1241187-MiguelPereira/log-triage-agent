package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

public final class CausalContext {

    private Instant currentTime;
    private final Map<String, Instant> activeIpBlocks = new HashMap<>();
    private final Map<String, Instant> activeAccountLocks = new HashMap<>();

    void advanceTo(AuthEvent event) {
        this.currentTime = event.timestamp();
        if (currentTime != null) {
            activeIpBlocks.entrySet().removeIf(entry -> !currentTime.isBefore(entry.getValue()));
            activeAccountLocks.entrySet().removeIf(entry -> !currentTime.isBefore(entry.getValue()));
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