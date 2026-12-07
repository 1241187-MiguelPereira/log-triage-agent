package io.github.miguelpereira.logtriage.parser;


public record ConnectionKey(
        String sourceIp,
        int sourcePort,
        int pid
) {
}