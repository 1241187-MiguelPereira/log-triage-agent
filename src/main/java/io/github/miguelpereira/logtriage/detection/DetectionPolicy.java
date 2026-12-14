package io.github.miguelpereira.logtriage.detection;

import io.github.miguelpereira.logtriage.parser.AuthEvent;

@FunctionalInterface
public interface DetectionPolicy {
    StepOutcome evaluate(AuthEvent currentEvent, CausalContext context);
}