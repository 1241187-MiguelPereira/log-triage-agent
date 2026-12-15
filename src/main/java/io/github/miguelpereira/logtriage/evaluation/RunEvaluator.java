package io.github.miguelpereira.logtriage.evaluation;

import io.github.miguelpereira.logtriage.detection.PolicyAction;
import io.github.miguelpereira.logtriage.detection.ReplayResult;
import io.github.miguelpereira.logtriage.detection.ThreatClass;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

public final class RunEvaluator {

    private static final class DamageWindow {
        final Instant start;
        Instant end;
        final String target;
        final boolean ipScoped;

        DamageWindow(Instant start, Instant end, String target, boolean ipScoped) {
            this.start = start;
            this.end = end;
            this.target = target;
            this.ipScoped = ipScoped;
        }
    }

    public RunMetrics evaluate(List<TruthRecord> truthRecords, ReplayResult replayResult) {
        Objects.requireNonNull(truthRecords, "truthRecords");
        Objects.requireNonNull(replayResult, "replayResult");

        String scenarioId = truthRecords.stream()
                .map(TruthRecord::scenarioId)
                .filter(Objects::nonNull)
                .findFirst()
                .orElse("UNKNOWN");

        List<TruthRecord> benignRecords = truthRecords.stream()
                .filter(r -> r.actorType() == ActorType.BENIGN)
                .toList();
        List<TruthRecord> attackerRecords = truthRecords.stream()
                .filter(r -> r.actorType() == ActorType.ATTACKER)
                .toList();

        List<DamageWindow> damageWindows = buildDamageWindows(replayResult.actions());

        int benignBlocked = 0;
        Set<String> affectedBenignUsers = new LinkedHashSet<>();
        for (TruthRecord record : benignRecords) {
            if (isBlocked(record, damageWindows)) {
                benignBlocked++;
                if (record.account() != null) {
                    affectedBenignUsers.add(record.account());
                }
            }
        }

        double collateralDamageRate = benignRecords.isEmpty()
                ? 0.0
                : (double) benignBlocked / benignRecords.size();

        Set<String> attackerIps = attackerRecords.stream()
                .map(TruthRecord::publicIp)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());
        Set<String> attackerAccounts = attackerRecords.stream()
                .map(TruthRecord::account)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());

        Optional<Instant> firstAttackerTs = attackerRecords.stream()
                .map(TruthRecord::timestamp)
                .min(Instant::compareTo);

        Optional<PolicyAction> firstRelevantAction = firstAttackerTs.flatMap(episodeStart ->
                replayResult.actions().stream()
                        .filter(a -> !a.timestamp().isBefore(episodeStart))
                        .filter(a -> isRelevantToAttacker(a, attackerIps, attackerAccounts))
                        .min(Comparator.comparing(PolicyAction::timestamp))
        );

        Optional<Instant> firstRelevantActionTs = firstRelevantAction.map(PolicyAction::timestamp);

        Optional<Duration> detectionDelay = (firstAttackerTs.isPresent() && firstRelevantActionTs.isPresent())
                ? Optional.of(Duration.between(firstAttackerTs.get(), firstRelevantActionTs.get()))
                : Optional.empty();

        boolean episodeMissed = !attackerRecords.isEmpty() && firstRelevantAction.isEmpty();
        int attackerAfterAction = 0;
        int attackerBlockedAfterAction = 0;
        int attackerUnblockedAfterAction = 0;
        for (TruthRecord record : attackerRecords) {
            if (firstRelevantActionTs.isEmpty() || record.timestamp().isAfter(firstRelevantActionTs.get())) {
                attackerAfterAction++;
                if (isBlocked(record, damageWindows)) {
                    attackerBlockedAfterAction++;
                } else {
                    attackerUnblockedAfterAction++;
                }
            }
        }

        boolean maliciousSuccessBeforeAction = attackerRecords.stream()
                .filter(r -> "SUCCESS".equalsIgnoreCase(r.observedOutcome()))
                .anyMatch(r -> firstRelevantActionTs.isEmpty()
                        || !r.timestamp().isAfter(firstRelevantActionTs.get()));

        ThreatClass expectedClass = expectedClassForScenario(scenarioId);
        ThreatClass predictedClass = replayResult.highestPriorityClass();

        return new RunMetrics(
                scenarioId,
                expectedClass,
                predictedClass,
                benignRecords.size(),
                benignBlocked,
                collateralDamageRate,
                affectedBenignUsers.size(),
                attackerRecords.size(),
                attackerAfterAction,
                attackerBlockedAfterAction,
                attackerUnblockedAfterAction,
                detectionDelay,
                firstRelevantActionTs,
                episodeMissed,
                maliciousSuccessBeforeAction
        );
    }

    private boolean isRelevantToAttacker(
            PolicyAction action,
            Set<String> attackerIps,
            Set<String> attackerAccounts
    ) {
        if (action instanceof PolicyAction.BlockIpAction blockIp) {
            return attackerIps.contains(blockIp.sourceIp());
        }
        if (action instanceof PolicyAction.LockAccountAction lockAccount) {
            return attackerAccounts.contains(lockAccount.username());
        }
        return false;
    }

    private List<DamageWindow> buildDamageWindows(List<PolicyAction> actions) {
        List<DamageWindow> windows = new ArrayList<>();
        for (PolicyAction action : actions) {
            if (action instanceof PolicyAction.BlockIpAction blockIp) {
                windows.add(new DamageWindow(
                        blockIp.timestamp(),
                        blockIp.expiresAt(),
                        blockIp.sourceIp(),
                        true
                ));
            } else if (action instanceof PolicyAction.UnblockIpAction unblockIp) {
                Instant unblockTs = unblockIp.timestamp();
                for (DamageWindow w : windows) {
                    if (w.ipScoped
                            && w.target.equals(unblockIp.sourceIp())
                            && !unblockTs.isBefore(w.start)
                            && unblockTs.isBefore(w.end)) {
                        w.end = unblockTs;
                    }
                }
            } else if (action instanceof PolicyAction.LockAccountAction lockAccount) {
                windows.add(new DamageWindow(
                        lockAccount.timestamp(),
                        lockAccount.expiresAt(),
                        lockAccount.username(),
                        false
                ));
            }
        }
        return windows;
    }

    private boolean isBlocked(TruthRecord record, List<DamageWindow> windows) {
        Instant ts = record.timestamp();
        for (DamageWindow w : windows) {
            if (!ts.isBefore(w.start) && ts.isBefore(w.end)) {
                if (w.ipScoped && w.target.equals(record.publicIp())) {
                    return true;
                }
                if (!w.ipScoped && w.target.equals(record.account())) {
                    return true;
                }
            }
        }
        return false;
    }

    private ThreatClass expectedClassForScenario(String scenarioId) {
        String upper = scenarioId.toUpperCase(Locale.ROOT);
        if (upper.startsWith("S8")) {
            return ThreatClass.NORMAL;
        }
        if (upper.startsWith("S7")) {
            return ThreatClass.MIXED_IP;
        }
        if (upper.startsWith("S6")) {
            return ThreatClass.COMPROMISE_RISK;
        }
        return ThreatClass.CLEAR_ATTACK;
    }
}