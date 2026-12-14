package io.github.miguelpereira.logtriage.detection;

public enum ThreatClass {
    NORMAL(0),
    CLEAR_ATTACK(1),
    MIXED_IP(2),
    COMPROMISE_RISK(3);

    private final int priorityRank;

    ThreatClass(int priorityRank) {
        this.priorityRank = priorityRank;
    }

    public boolean isHigherPriorityThan(ThreatClass other) {
        return this.priorityRank > other.priorityRank;
    }
}
