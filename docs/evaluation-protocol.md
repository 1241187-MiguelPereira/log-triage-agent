# Evaluation protocol

**Project:** SSH attack detection and triage behind shared IP addresses (CGNAT), in a containerised lab.
**Course:** Cybersecurity, AGH University of Krakow. **Deadline:** 19 January 2027.
**Status:** DRAFT v0.1 (4 December 2026). Freeze this document before running the main experiments; afterwards record every change in the [change log](#15-change-log) with its reason.


---

## 1. Purpose

Write down, before running experiments, what is measured, how, and what counts as success, so that criteria are not adjusted after seeing results. Items marked **TBD** or **[verify]** are not yet established and must be resolved (and recorded) before the freeze.

## 2. Motivation (from the lecturer's feedback)

Generic blockers such as fail2ban work badly on public networks. Behind a large ISP (CGNAT), many customers share one public IP, malware performs near-constant credential stuffing through it, and that IP ends up banned almost permanently, which also locks out legitimate users. A useful system should therefore consider patterns of behaviour and not only the number of failures per IP.

## 3. Research questions

- **RQ1 (core).** When legitimate users and an attacker share one source IP, how many legitimate logins does an IP-threshold blocker (fail2ban-style) deny, compared with a behaviour-based policy, and what does each policy let the attacker achieve (security effectiveness)?
- **RQ2 (small experiment).** Does an LLM-assisted triage report add value over the rule-based report (prioritisation, explanation), and at what cost (latency, tokens, faithfulness, consistency)? The LLM never decides detections and never acts.
- **RQ3 (stretch).** Is an LLM-based analyser vulnerable to prompt injection through attacker-controlled log fields, and which mitigations help?

**Decision rule:** if RQ1 results are ready by **22 December 2026**, proceed with RQ2; otherwise drop the LLM component. RQ3 only if RQ2 is finished.

## 4. Lab and observed log format

**Components (to confirm against `docker-compose.yml`):** `victim` (OpenSSH server with test accounts), a NAT router container (the victim sees source IP `172.28.2.254`, **[verify]** that this is the router), one or more client containers behind the router (benign users and attacker), and a collection volume (`lab/output/`).

**Observed in the first real test** (one failed login):

- Timestamps are ISO 8601 with microseconds and offset (for example `2026-12-03T22:05:09.963464+00:00`).
- One failed password produced three lines: a `pam_unix(sshd:auth): authentication failure` line, a `Failed password for USER from IP port N ssh2` line, and a `Connection closed by authenticating user USER IP port N [preauth]` line.
- Each connection has its own `sshd[PID]` and ephemeral source port. The PID is shared by all lines of that connection.
- sshd start-up writes two `Server listening on ...` lines (IPv4 and IPv6) that must be ignored.
- The `Failed password` line came about 1.9 s after the PAM line. **[verify]** this is the failure delay imposed after a wrong password.

**Still to observe:** invalid user, successful login (password and, if used, key), several failures on one connection, parallel connections from one IP, two clients behind the router. Each observation becomes a parser test case.

## 5. Definitions

- **Legitimate attempt:** a login attempt started by a benign simulated user (known from the truth log).
- **Attack episode:** one scenario instance together with its source IP (for distributed attacks: the scenario instance together with the targeted account).
- **Truth log:** every scripted action is recorded outside the server log (timestamp, actor, scenario id, source IP, account, intended outcome, observed outcome). It is used **only for evaluation, never for detection**.
- **Block action:** a policy decision that denies new connections from an IP, or new logins for an account, during a block window.
- **Damage window:** `[t_block, t_block + bantime]` for the blocking action under evaluation.

## 6. Scenarios

| Id | Scenario | Priority |
|---|---|---|
| S1 | High-rate brute force, one IP, one account (root) | MUST |
| S2 | Username enumeration (many invalid accounts) | MUST |
| S3 | Repeated root login attempts | MUST |
| S4 | Low-and-slow attack (long gaps; runs in real time, in the background) | SHOULD |
| S5 | Distributed attack on one valid account (several source IPs) | SHOULD |
| S6 | Many failures followed by a success on the same account (compromise-like) | SHOULD |
| S7 | Shared IP: legitimate users and an attacker behind the same NAT address | MUST |
| S8 | Benign rush hour: many legitimate users logging in at the same time behind one IP (some with typos) | MUST |

Each scenario is run at least **5 times**. Record seeds where randomness is used, the image tags or digests, and the versions of OpenSSH, fail2ban and Java.

## 7. Policies under evaluation

All policies are evaluated **offline on the same complete logs, with the same method**. Real blocking runs (section 9) only validate the baseline model.

| Policy | Description |
|---|---|
| P0 No action | Reference: shows what the attacker achieves when nothing is done. |
| P1 Threshold baseline (fail2ban-style) | Block the source IP when at least `maxretry` failures occur within `findtime`; block lasts `bantime`. |
| P1b Tuned baseline | Same rule with a more tolerant setting, to show the trade-off between fewer lockouts and more missed attacks. |
| P2 Behavioural policy | Classify behaviour from the server log and map the class to an action (below). |

**P1 parameters: TBD.** Read them from the fail2ban version actually installed in the lab image, and record: version, effective `maxretry`, `findtime`, `bantime`, filter `mode`, `ignoreip`, and the counting rule (which log lines count as one failure, in particular the duplicated PAM line). Sources disagree on defaults between versions, so nothing is assumed.

**Naming:** the model is called a *fail2ban-style threshold baseline*, never simply fail2ban.

## 8. Behavioural detector and response policy

**Signals visible in the server log (no use of the truth log):** failures on accounts that exist versus accounts that do not; number of distinct accounts tried; successes and failures on the same account; number of parallel connections from one IP; many IPs failing on the same account; timing between attempts (a hypothesis to measure, not a given, because attackers can parallelise or slow down).

**Classes:** `NORMAL`, `CLEAR_ATTACK`, `MIXED_IP`, `COMPROMISE_RISK`. `MIXED_IP` is inferred from signals; the truth log only evaluates whether the inference was right.

**Class to action mapping (modelled):**

| Class | Modelled action |
|---|---|
| `CLEAR_ATTACK` | Block the source IP (same mechanism as P1). |
| `MIXED_IP` | Do not block the IP. Apply an account-level mitigation to the targeted accounts. |
| `COMPROMISE_RISK` (failures then success on the same account) | Account-level action on the affected account (lock or credential reset). |
| `NORMAL` | No action. |

**Assumptions and limits (stated in the report):**

- Account-level actions are **modelled, not implemented in sshd**. Their cost to the legitimate owner of an affected account is counted as collateral damage.
- Invalid accounts cannot be locked; the server still spends resources on those connections.
- The policy protects against intrusion by guessing credentials; it does not stop volumetric denial of service.
- If an attacker and the legitimate owner use the same account from the same IP, the log cannot separate them.

## 9. Method

1. Run each scenario in the lab and keep the complete server log plus the truth log.
2. Replay the complete log through each policy (P0, P1, P1b, P2) with identical code paths for event handling, and compute the metrics below.
3. **Validate the baseline model against the real tool:** run real fail2ban with banning enabled in 2 or 3 scenarios, compare its ban timestamps with the baseline model's, and report the agreement. Use `fail2ban-regex` to confirm which log lines the real filter counts as failures and whether it reads the ISO 8601 dates.
4. **Open-session test (real runs only):** keep one legitimate SSH session open before the attack, trigger the ban, and record whether the session survives. This depends on the firewall rule order and is not assumed.
5. **Stop-loss:** at most 60 to 90 minutes to get real blocking working inside the containers. If it does not work, document the obstacle and continue with the baseline calibrated from the real configuration and `fail2ban-regex`.

## 10. Metrics

Always report **both sides**: a policy that never acts has zero collateral damage and zero protection.

**Collateral damage (legitimate users)**

- Legitimate attempts that start inside a damage window, as a count and as a fraction of all legitimate attempts.
- Number of distinct legitimate users affected.
- Sessions that were already open when the block started are measured separately (section 9, step 4).

**Security effectiveness**

- Malicious attempts that reached the server after the first action against the episode.
- Detection delay: time of first action minus time of first malicious attempt.
- Episodes with no action (missed).
- Episodes in which a malicious attempt succeeded before any action.

**Classification quality (P2 only):** confusion matrix of predicted class against scenario label; precision and recall per class.

**Processing:** time and memory for N log lines (sanity check).

**Statistics:** report mean and standard deviation over runs; do not claim more than the number of runs supports.

## 11. LLM component (only if the decision rule in section 3 is met)

- The model receives structured findings, never raw logs by default, and returns JSON validated against a schema. It has read-only tools, at most 5 steps, low temperature, and a rules-only fallback.
- **Metrics:** valid JSON rate, faithfulness (details not present in the findings), consistency over at least 5 runs, a manual 1 to 5 rubric (correctness, prioritisation, actionability, clarity) scored blind to the model when possible, latency, tokens and rate-limit errors.
- **RQ3 (if reached):** canary-string payloads in attacker-controlled fields; attack success rate per model and per defence.
- Provider limits and model availability change; record exact model names, dates and settings.

## 12. Threats to validity and limitations

- Lab traffic is scripted: neither real users nor real attackers, and attack tools and timing are only a sample of what exists.
- The model of an ISP address (one NAT container) is a simplification of a real CGNAT.
- Parts of the evaluation are offline replays; real blocking was validated only in a few runs.
- Fail2ban behaviour depends on version, mode and configuration; results are for the recorded configuration.
- LLM output is non-deterministic and models change over time.
- Small number of runs.

## 13. Ethics and safety

Attacks are run only against the project's own containers on an isolated internal network with no internet exposure. No real malware. Small wordlists. No third-party targets. No real keys or real server logs are committed; secrets live only in an ignored `.env` file.

## 14. Open items (resolve and record before the freeze)

- [ ] Lecturer confirmation of scope; access to the shared schedule.
- [ ] Base image of the victim and the versions of OpenSSH and fail2ban.
- [ ] Effective fail2ban parameters and the counting rule (output of `fail2ban-regex`).
- [ ] Whether fail2ban's filter reads the ISO 8601 dates and counts each failure once.
- [ ] That `172.28.2.254` is the NAT router, and that two clients behind it appear with the same source IP.
- [ ] Log lines for: invalid user, successful login, several failures on one connection, parallel connections.
- [ ] The failure delay and the maximum authentication attempts per connection (check the sshd configuration; do not assume).
- [ ] How real blocking behaves on established connections.
- [ ] Layout of truth log files and where results are stored.

## 15. Change log

| Date | Version | Change | Reason |
|---|---|---|---|
| 2026-12-04 | 0.1 | First draft | Consolidates decisions after the lecturer's feedback on CGNAT and behavioural detection |