# Log Triage Agent

An experimental SSH intrusion detection and response system for shared-IP environments (CGNAT), written in Java 21.

## Motivation

Traditional IP-based blocking mechanisms, such as Fail2ban, can inadvertently block legitimate users when multiple clients share the same public IP address through Carrier-Grade NAT (CGNAT).

This project investigates whether behaviour-based detection can reduce collateral damage to legitimate users while maintaining effective protection against SSH authentication attacks.

A reproducible Docker laboratory simulates a shared-IP environment for experimental evaluation.

## Detection Policies

Four policies are evaluated through offline replay of SSH authentication logs.

| Policy | Description |
| --- | --- |
| P0 | No intervention. |
| P1 | Fail2ban-style baseline: 5 failure hits within 600s, with a 600s IP ban. |
| P1b | Tuned baseline: 12 failure hits within 600s, with a 300s IP ban. |
| P2 | Behaviour-based detection using authentication history, source IPs and user accounts. |

P2 distinguishes between four behavioural classifications:

| Classification | Modelled response |
| --- | --- |
| `NORMAL` | No intervention. |
| `CLEAR_ATTACK` | Temporary IP ban. |
| `MIXED_IP` | Preserve or unblock the shared IP and selectively lock targeted accounts when applicable. |
| `COMPROMISE_RISK` | Temporary account lock. |

The experimental design, detection rules and evaluation metrics are documented in the [evaluation protocol](docs/evaluation-protocol.md).

## Build and Test

Requirements: JDK 21 and Maven.

```bash
mvn verify
```

Test coverage report: `target/site/jacoco/index.html`.

## Licence

[MIT](LICENSE)



