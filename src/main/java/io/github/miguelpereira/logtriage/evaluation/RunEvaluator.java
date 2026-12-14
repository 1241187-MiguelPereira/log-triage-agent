package io.github.miguelpereira.logtriage.evaluation;

import io.github.miguelpereira.logtriage.detection.PolicyAction;
import io.github.miguelpereira.logtriage.detection.ReplayResult;
import io.github.miguelpereira.logtriage.detection.ThreatClass;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

public final class RunEvaluator {

    private record DamageWindow(String target, boolean ipScoped, Instant start, Instant end) {
        boolean contains(Instant ts) {
            return !ts.isBefore(start) && ts.isBefore(end);
        }
    }

    public RunMetrics evaluate(List<TruthRecord> truthRecords, ReplayResult replayResult) {
        Objects.requireNonNull(truthRecords, "truthRecords");
        Objects.requireNonNull(replayResult, "replayResult");

        String scenarioId = truthRecords.stream()
                .map(TruthRecord::scenarioId)
                .filter(s -> s != null && !s.isBlank())
                .findFirst()
                .orElse("UNKNOWN");

        ThreatClass expectedClass = expectedClassForScenario(scenarioId);
        ThreatClass predictedClass = replayResult.highestPriorityClass();

        List<DamageWindow> damageWindows = buildDamageWindows(replayResult.actions());

        int benignTotal = 0;
        int benignBlocked = 0;
        Set<String> affectedBenignUsers = new HashSet<>();

        int attackerTotal = 0;
        Instant firstAttackTime = null;

        for (TruthRecord record : truthRecords) {
            if (record.isBenign()) {
                benignTotal++;
                if (isBlocked(record, damageWindows)) {
                    benignBlocked++;
                    affectedBenignUsers.add(record.actor());
                }
            } else if (record.isAttacker()) {
                attackerTotal++;
                if (firstAttackTime == null || record.timestamp().isBefore(firstAttackTime)) {
                    firstAttackTime = record.timestamp();
                }
            }
        }

        Instant firstActionTime = replayResult.actions().stream()
                .filter(a -> a instanceof PolicyAction.BlockIpAction || a instanceof PolicyAction.LockAccountAction)
                .map(PolicyAction::timestamp)
                .min(Instant::compareTo)
                .orElse(null);

        int attackerAfterFirstAction = 0;
        boolean maliciousSuccessBeforeAction = false;

        for (TruthRecord record : truthRecords) {
            if (!record.isAttacker()) {
                continue;
            }
            if (firstActionTime == null || record.timestamp().isAfter(firstActionTime)) {
                attackerAfterFirstAction++;
            }
            if (record.isObservedSuccess()
                    && (firstActionTime == null || !record.timestamp().isAfter(firstActionTime))) {
                maliciousSuccessBeforeAction = true;
            }
        }

        Optional<Duration> detectionDelay = (firstAttackTime != null && firstActionTime != null)
                ? Optional.of(Duration.between(firstAttackTime, firstActionTime))
                : Optional.empty();

        boolean episodeMissed = attackerTotal > 0 && firstActionTime == null;
        double collateralRate = benignTotal == 0 ? 0.0 : (double) benignBlocked / benignTotal;

        return new RunMetrics(
                scenarioId,
                expectedClass,
                predictedClass,
                benignTotal,
                benignBlocked,
                collateralRate,
                affectedBenignUsers.size(),
                attackerTotal,
                attackerAfterFirstAction,
                detectionDelay,
                episodeMissed,
                maliciousSuccessBeforeAction
        );
    }

    public static ThreatClass expectedClassForScenario(String scenarioId) {
        if (scenarioId == null) {
            return ThreatClass.NORMAL;
        }
        String normalized = scenarioId.trim().toUpperCase(Locale.ROOT);
        if (normalized.startsWith("S1")
                || normalized.startsWith("S2")
                || normalized.startsWith("S3")
                || normalized.startsWith("S4")
                || normalized.startsWith("S5")) {
            return ThreatClass.CLEAR_ATTACK;
        }
        if (normalized.startsWith("S6")) {
            return ThreatClass.COMPROMISE_RISK;
        }
        if (normalized.startsWith("S7")) {
            return ThreatClass.MIXED_IP;
        }
        return ThreatClass.NORMAL;
    }

    private List<DamageWindow> buildDamageWindows(List<PolicyAction> actions) {
        List<DamageWindow> completed = new ArrayList<>();
        Map<String, DamageWindow> activeIpWindows = new HashMap<>();

        for (PolicyAction action : actions) {
            switch (action) {
                case PolicyAction.BlockIpAction block -> {
                    DamageWindow previous = activeIpWindows.put(
                            block.sourceIp(),
                            new DamageWindow(block.sourceIp(), true, block.timestamp(), block.expiresAt())
                    );
                    if (previous != null) {
                        completed.add(previous);
                    }
                }
                case PolicyAction.UnblockIpAction unblock -> {
                    DamageWindow active = activeIpWindows.remove(unblock.sourceIp());
                    if (active != null) {
                        Instant effectiveEnd = unblock.timestamp().isBefore(active.end())
                                ? unblock.timestamp()
                                : active.end();
                        completed.add(new DamageWindow(active.target(), true, active.start(), effectiveEnd));
                    }
                }
                case PolicyAction.LockAccountAction lock ->
                        completed.add(new DamageWindow(lock.username(), false, lock.timestamp(), lock.expiresAt()));
            }
        }
        completed.addAll(activeIpWindows.values());
        return completed;
    }

    private boolean isBlocked(TruthRecord record, List<DamageWindow> windows) {
        for (DamageWindow window : windows) {
            if (!window.contains(record.timestamp())) {
                continue;
            }
            if (window.ipScoped() && window.target().equals(record.publicIp())) {
                return true;
            }
            if (!window.ipScoped() && window.target().equals(record.account())) {
                return true;
            }
        }
        return false;
    }
}
