package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public final class CausalReplayEngine {

    public ReplayResult replay(List<AuthEvent> events, DetectionPolicy policy) {
        Objects.requireNonNull(events, "events");
        Objects.requireNonNull(policy, "policy");

        CausalContext context = new CausalContext();
        List<PolicyAction> emittedActions = new ArrayList<>();
        List<StepOutcome> outcomes = new ArrayList<>();
        Instant lastTimestamp = null;

        for (AuthEvent event : events) {
            if (event == null || event.timestamp() == null) {
                continue;
            }
            if (lastTimestamp != null && event.timestamp().isBefore(lastTimestamp)) {
                throw new IllegalArgumentException(
                        "Out-of-order event timestamp " + event.timestamp() + " after " + lastTimestamp
                );
            }
            lastTimestamp = event.timestamp();

            context.advanceTo(event);
            StepOutcome outcome = policy.evaluate(event, context);
            outcomes.add(outcome);

            for (PolicyAction action : outcome.actions()) {
                context.registerAction(action);
                emittedActions.add(action);
            }
        }

        return new ReplayResult(emittedActions, outcomes);
    }
}