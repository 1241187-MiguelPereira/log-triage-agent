package io.github.miguelpereira.logtriage.evaluation;

import io.github.miguelpereira.logtriage.detection.ThreatClass;

import java.util.EnumMap;
import java.util.Map;

public final class ConfusionMatrix {

    private final Map<ThreatClass, Map<ThreatClass, Integer>> counts = new EnumMap<>(ThreatClass.class);

    public ConfusionMatrix() {
        for (ThreatClass expected : ThreatClass.values()) {
            Map<ThreatClass, Integer> row = new EnumMap<>(ThreatClass.class);
            for (ThreatClass predicted : ThreatClass.values()) {
                row.put(predicted, 0);
            }
            counts.put(expected, row);
        }
    }

    public void record(ThreatClass expected, ThreatClass predicted) {
        counts.get(expected).merge(predicted, 1, Integer::sum);
    }

    public int count(ThreatClass expected, ThreatClass predicted) {
        return counts.get(expected).get(predicted);
    }

    public double precision(ThreatClass target) {
        int tp = count(target, target);
        int predictedTotal = 0;
        for (ThreatClass expected : ThreatClass.values()) {
            predictedTotal += count(expected, target);
        }
        return predictedTotal == 0 ? 0.0 : (double) tp / predictedTotal;
    }

    public double recall(ThreatClass target) {
        int tp = count(target, target);
        int actualTotal = 0;
        for (ThreatClass predicted : ThreatClass.values()) {
            actualTotal += count(target, predicted);
        }
        return actualTotal == 0 ? 0.0 : (double) tp / actualTotal;
    }
}
