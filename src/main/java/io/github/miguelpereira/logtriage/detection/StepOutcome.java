package io.github.miguelpereira.logtriage.detection;

import java.util.List;
import java.util.Objects;

public record StepOutcome(
        ThreatClass classification,
        List<PolicyAction> actions
) {
    public StepOutcome {
        Objects.requireNonNull(classification, "classification");
        actions = actions == null ? List.of() : List.copyOf(actions);
    }

    public static StepOutcome normal() {
        return new StepOutcome(ThreatClass.NORMAL, List.of());
    }
}