package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;

/** Política P0: referência sem intervenção. */
public final class NoOpPolicy implements DetectionPolicy {

    @Override
    public StepOutcome evaluate(AuthEvent currentEvent, CausalContext context) {
        return StepOutcome.normal();
    }
}