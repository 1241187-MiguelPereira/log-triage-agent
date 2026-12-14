package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;
import io.github.miguelpereira.logtriage.parser.EventType;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Política P2: deteção comportamental ciente de CGNAT e risco de compromisso. */
public final class BehaviouralPolicy implements DetectionPolicy {

    private static final int FAILURE_THRESHOLD = 5;
    private static final Duration SHORT_WINDOW = Duration.ofSeconds(600);
    private static final Duration LONG_WINDOW = Duration.ofSeconds(3600);
    private static final Duration ACTION_DURATION = Duration.ofSeconds(600);

    @Override
    public StepOutcome evaluate(AuthEvent currentEvent, CausalContext context) {
        String sourceIp = currentEvent.sourceIp();
        if (sourceIp == null) {
            return StepOutcome.normal();
        }

        boolean isSuccess = isSuccessfulLogin(currentEvent.type());
        boolean isFailure = context.isFailureHit(currentEvent);
        if (!isSuccess && !isFailure) {
            return StepOutcome.normal();
        }

        Instant now = currentEvent.timestamp();
        String username = currentEvent.username();
        long ipHits = context.ipFailureHitsInWindow(sourceIp, SHORT_WINDOW);
        long accountHits = username != null ? context.accountFailureHitsInWindow(username, SHORT_WINDOW) : 0;

        // Prioridade 1: COMPROMISE_RISK (mesma conta com >= 5 falhas em 600s + login válido)
        if (username != null
                && accountHits >= FAILURE_THRESHOLD
                && context.hasValidLoginOnAccountFromIp(sourceIp, username, LONG_WINDOW)) {
            List<PolicyAction> actions = new ArrayList<>();
            if (!currentEvent.invalidUser() && !context.isAccountLocked(username)) {
                actions.add(new PolicyAction.LockAccountAction(now, username, ACTION_DURATION));
            }
            return new StepOutcome(ThreatClass.COMPROMISE_RISK, actions);
        }

        // Prioridade 2: MIXED_IP (IP sob ataque/bloqueado, mas com utilizador legítimo limpo em 3600s)
        boolean hasCleanValidUser = context.hasCleanValidLoginFromIp(
                sourceIp, LONG_WINDOW, SHORT_WINDOW, FAILURE_THRESHOLD
        );
        if ((ipHits >= FAILURE_THRESHOLD || context.isIpBlocked(sourceIp)) && hasCleanValidUser) {
            List<PolicyAction> actions = new ArrayList<>();
            if (context.isIpBlocked(sourceIp)) {
                actions.add(new PolicyAction.UnblockIpAction(now, sourceIp, "valid_login_on_shared_ip"));
            }
            if (isFailure
                    && username != null
                    && !currentEvent.invalidUser()
                    && !context.isAccountLocked(username)
                    && (accountHits >= FAILURE_THRESHOLD
                    || currentEvent.type() == EventType.MAX_AUTH_ATTEMPTS_EXCEEDED)) {
                actions.add(new PolicyAction.LockAccountAction(now, username, ACTION_DURATION));
            }
            return new StepOutcome(ThreatClass.MIXED_IP, actions);
        }

        // Prioridade 3: CLEAR_ATTACK (IP com >= 5 falhas em 600s e sem logins legítimos)
        if (isFailure && ipHits >= FAILURE_THRESHOLD) {
            List<PolicyAction> actions = new ArrayList<>();
            if (!context.isIpBlocked(sourceIp)) {
                actions.add(new PolicyAction.BlockIpAction(now, sourceIp, ACTION_DURATION));
            }
            return new StepOutcome(ThreatClass.CLEAR_ATTACK, actions);
        }

        return StepOutcome.normal();
    }

    private boolean isSuccessfulLogin(EventType type) {
        return type == EventType.ACCEPTED_PASSWORD || type == EventType.ACCEPTED_PUBLICKEY;
    }
}