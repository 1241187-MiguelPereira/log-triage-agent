# Evaluation Protocol

- **Project:** SSH attack detection and triage behind shared IP addresses (CGNAT), in a containerised lab.
- **Course:** Cybersecurity, AGH University of Krakow. **Deadline:** 19 January 2027.
- **Status:** FROZEN v1.0 (6 December 2026, git tag `protocol-v1.0`). Do not modify parameters or success criteria without recording every change and its reason in Section 15.
- **Lecturer approval:** The general concept was acknowledged by the lecturer (M. Zachara), who asked for a system based on behaviour patterns. The scope below has not yet been formally confirmed by him.

## 1. Purpose

Write down, before running experiments, what is measured, how, and what counts as success, so that criteria are not adjusted after seeing results.

## 2. Motivation (from the lecturer's feedback)

Generic blockers such as `fail2ban` work badly on public networks. Behind a large ISP (CGNAT), many customers share one public IP, malware performs near-constant credential stuffing through it, and that IP ends up banned almost permanently, which also locks out legitimate users. A useful system should therefore consider patterns of behaviour and not only the number of failures per IP.

## 3. Research Questions

- **RQ1 (core):** When legitimate users and an attacker share one source IP, how many legitimate logins does an IP-threshold blocker (`fail2ban`-style) deny, compared with a behaviour-based policy, and what does each policy let the attacker achieve (security effectiveness)?
- **RQ2 (small experiment):** Does an LLM-assisted triage report add value over the rule-based report (prioritisation, explanation), and at what cost (latency, tokens, faithfulness, consistency)? The LLM never decides detections and never acts.
- **RQ3 (stretch):** Is an LLM-based analyser vulnerable to prompt injection through attacker-controlled log fields, and which mitigations help?

**Decision rule:** If RQ1 results are ready by 22 December 2026, proceed with RQ2; otherwise drop the LLM component. RQ3 only if RQ2 is finished.

## 4. Lab and Observed Log Format

- **Components (confirmed against `lab/docker-compose.yml` and Dockerfiles):**
  - `victim`: `debian:bookworm-slim` running `openssh-server 1:9.2p1-2+deb12u10` (raw output in `docs/evidence/openssh-version.txt`) and `rsyslog`, writing to `/var/log/ssh/auth.log` (mounted from `lab/output/`), IP `172.28.2.10` on `server_net`. OpenSSH 9.2 predates `PerSourcePenalties` (introduced in 9.8), so the server applies no built-in per-source throttling beyond `MaxAuthTries` and authentication failure delay.
  - `nat-router`: dual-homed container (`172.28.1.254` on `isp_net`, `172.28.2.254` on `server_net`) performing `iptables -t nat -A POSTROUTING ... -j MASQUERADE`. Confirmed that `victim` sees `172.28.2.254` as the source IP for all traffic coming from behind the router.
  - Clients behind the router: `client-test` (`lab-client`, `172.28.1.10`) and `client-test-2` (`lab-client-2`, `172.28.1.11`) on `alpine:3.20` (`openssh-client`, `iproute2`, `sshpass`, `hydra`), routing `172.28.2.0/24` via `172.28.1.254`.
- **Effective `sshd` configuration (raw output in `docs/evidence/sshd-effective-config.txt`):**
  - `permitrootlogin = without-password`
  - `maxauthtries = 6`
  - `logingracetime = 120`
  - `usepam = yes`
  - `passwordauthentication = yes`
  - `pubkeyauthentication = yes`
- **Observed log patterns (reproducible samples in `samples/lab-auth-29lines.log` [29 auth/connection lines + 1 final daemon termination line = 30 lines; original filename retained for continuity], `samples/lab-hydra-calibration.log` [34 lines], and `samples/lab-root-calibration.log` [7 lines]):**
  - **Timestamps:** ISO 8601 with microseconds and UTC offset (e.g. `2026-12-03T22:05:09.963464+00:00`).
  - **Failed login on an existing user:** `pam_unix(sshd:auth): authentication failure ... user=USER` is emitted **once** per TCP connection on the first failed attempt, followed ~1.9–2.5 s later by `Failed password for USER from IP port N ssh2`. Additional failed attempts on the same TCP connection emit only `Failed password` lines, and on disconnect PAM logs `PAM <M> more authentication failures; ... user=USER`.
  - **Password attempts against `root` (`samples/lab-root-calibration.log`, `docs/evidence/fail2ban-root-raw.txt`):** Even with `permitrootlogin = without-password`, `sshd` processes password attempts for `root` and logs standard `Failed password for root from IP port N ssh2` lines (+1 hit each in `fail2ban`), while Hydra's 0-password pre-check probe generates 0 hits because `root` exists. Password authentication for `root` cannot succeed under this realistic default, though the log lines themselves do not reveal `permitrootlogin` to the detector.
  - **Failed login on an invalid user:** `Invalid user USER from IP port N` is emitted once when the connection declares an unknown username, followed on each password attempt by `pam_unix(sshd:auth): check pass; user unknown` and `Failed password for invalid user USER from IP port N ssh2`. `pam_unix(sshd:auth): authentication failure ... rhost=IP ` (without `user=`, note trailing space) is emitted once on the first attempt, and `PAM <M> more authentication failures` on disconnect.
  - **Exceeding `maxauthtries = 6` (`samples/lab-hydra-calibration.log`):** After 6 `Failed password` lines on one connection, a 7th authentication attempt on the same socket is rejected before PAM password verification with `error: maximum authentication attempts exceeded for USER from IP port N ssh2 [preauth]`, immediately followed by `Disconnecting authenticating user USER IP port N: Too many authentication failures [preauth]` and the informational line `PAM service(sshd) ignoring max retries; 6 > 3`.
  - **Attack tool (`hydra`) calibration (`docs/evidence/hydra-command-and-version.txt`):** Calibration tests used `Hydra v9.5` with `-t 1 -f` (single task). In that configuration, Hydra opened a 0-password pre-check connection (`Received disconnect ... :11: Bye Bye [preauth]`) before brute-forcing (0 hits on an existing user; +1 hit via `Invalid user` on a non-existent user), sent up to `maxauthtries = 6` attempts per connection, and paused ~27.7 s after `Too many authentication failures` before opening a follow-up connection.
  - **Successful login:** `Accepted password for USER from IP port N ssh2` (or `Accepted publickey for USER from IP port N ssh2...`), followed by `pam_unix(sshd:session)` and `pam_env` lines. Session disconnect (`Received disconnect` / `Disconnected from user USER IP port N`) can be logged by a child `sshd[PID]` different from the login `PID`; correlating session start and end therefore requires `(sourceIp, sourcePort)` in addition to `PID`.
  - **CGNAT and parallel connections:** `client-test` (`172.28.1.10`) and `client-test-2` (`172.28.1.11`) both appear to `victim` as `172.28.2.254`. Simultaneous connections appear as concurrent `sshd[PID]` processes with distinct ephemeral source ports.
  - **Client tooling note (benign vs. attack simulation):** `sshpass` aborts immediately after the first denied password (1 failure per TCP connection), which is a tool artefact rather than standard human client behaviour. By default, OpenSSH `ssh` prompts up to **3 times** on the same TCP connection (`NumberOfPasswordPrompts = 3`). Realistic benign user simulation in S7 and S8 therefore requires driving the real `ssh` client (e.g. via `expect`) so human typos can generate up to 3 password attempts on one connection.
  - **Daemon lifecycle lines:** `Server listening on 0.0.0.0 port 22.`, `Server listening on :: port 22.`, and `Received signal 15; terminating.` — all ignored.

## 5. Definitions and Results Layout

- **Legitimate attempt:** A login attempt started by a benign simulated user (known from the truth log).
- **Attack episode:** One scenario instance together with its source IP (for distributed attacks: the scenario instance together with the targeted account).
- **Truth log & results directory (`results/<scenario_id>-run<N>/`):** Every scenario run stores its artefacts in a self-contained directory containing:
  - `auth.log`: Complete server log captured from `/var/log/ssh/auth.log` for that run.
  - `truth.csv`: External ground-truth log recorded by the traffic generators (never read by detectors) with columns: `timestamp,actor,actor_type,scenario_id,client_container,public_ip,account,intended_outcome,observed_outcome,prompt_attempts` (`actor_type` $\in$ `{"BENIGN", "ATTACKER"}`).
  - `run-metadata.json`: Random seed, tool concurrency flags (e.g. `hydra_tasks`), container image digests, and versions of OpenSSH, `fail2ban`, `hydra`, and Java.
- **Block action:** A policy decision that denies new connections from an IP (`BlockIpAction`), or new logins for an account (`LockAccountAction`), during a block window. An IP block may be lifted early (`UnblockIpAction`) by a causal adaptive policy when distinct legitimate activity appears on that IP.
- **Damage window:** `[t_block, t_end]` for the blocking action under evaluation, where `t_end = min(t_block + bantime, t_unblock)`.

## 6. Scenarios

| Id | Scenario | Target / Accounts / Traffic Profile | Priority |
| :--- | :--- | :--- | :--- |
| **S1** | High-rate brute force, one IP, one account (`root`) | `root` (`permitrootlogin = without-password`); concurrency sweep (`hydra -t 1`, `-t 4`, `-t 16`, 60 attempts per run) | MUST |
| **S2** | Username enumeration (many invalid accounts) | Non-existent accounts (`enum01`, `enum02`, ...); concurrency sweep (`hydra -t 1`, `-t 4`, `-t 16`) | MUST |
| **S3** | Repeated `root` login attempts | `root` (`permitrootlogin = without-password`); moderate sequential attempts (`hydra -t 1`, ~12 attempts spaced over 2–3 min, above `maxretry = 5` without parallel saturation) | MUST |
| **S4** | Low-and-slow attack (long gaps; runs in real time, in the background) | Dedicated attack-target account (`targetuser`); slow pacing (`1` attempt every `160 s`, `6` attempts total, evading the `600s` window) | SHOULD |
| **S5** | Distributed attack on one valid account (several source IPs) | Dedicated attack-target account (`targetuser`), driven from 3 temporary client containers attached directly to the isolated internal `server_net` (`172.28.2.20`, `172.28.2.21`, `172.28.2.22`) | SHOULD |
| **S6** | Many failures followed by a success on the same account (compromise-like) | Dedicated attack-target account (`targetuser`, lab-only weak password documented in README; `6` failed attempts followed by `1` valid login) | SHOULD |
| **S7** | Shared IP: legitimate users and an attacker behind the same NAT address | Benign pool (`user01`..`user10`) + attacker targeting invalid/dedicated accounts behind `nat-router` (`172.28.2.254`) | MUST |
| **S8** | Benign rush hour: many legitimate users logging in at the same time behind one IP (some with typos, using standard 3-prompt `ssh` behaviour) | Benign pool (`user01`..`user10`) behind `nat-router` (`172.28.2.254`) | MUST |

Each scenario is run at least 5 times per configuration. Attacker task concurrency (`-t 1`, `-t 4`, `-t 16`, 5 runs each) is varied on the high-volume rate and enumeration scenarios (**S1** and **S2**); **S3–S8** run 5 times each under their single scenario-specific traffic profile.

## 7. Policies Under Evaluation

All policies are evaluated offline via a **strictly causal** event-stream replay over the complete logs: at event timestamp $t$, every policy decides using only events with `timestamp <= t` (no future lookahead). Real blocking runs (Section 9) validate the baseline model.

| Policy | Description |
| :--- | :--- |
| **P0** No action | Reference: shows what the attacker achieves when nothing is done. |
| **P1** Threshold baseline (`fail2ban`-style) | Block the source IP when `maxretry` matched failure lines occur within `findtime`; block lasts `bantime`. |
| **P1b** Tuned baseline | Same line-counting rule as P1 with tolerant CGNAT parameters: `maxretry = 12`, `findtime = 600s`, `bantime = 300s` (absorbs up to 3 legitimate users failing all 3 default `ssh` password prompts within 10 minutes = 9 hits; the 4th user triggers a ban on the 12th hit, or the 3rd user if all 3 also mistype their username at `1 + 3 = 4` hits each). |
| **P2** Behavioural policy | Causally classify behaviour from the server log up to timestamp $t$ and map the class to an action (Section 8). |

- **P1 parameters (raw evidence in `docs/evidence/fail2ban-calibration-raw.txt`):**
  - `maxretry = 5`
  - `findtime = 600s` (`10m`)
  - `bantime = 600s` (`10m`)
  - `mode = normal`
  - `ignoreip = none` (commented out by default; kept empty in evaluation so the NAT router IP is not whitelisted)
- **P1b parameters (fixed prior to experiments):**
  - `maxretry = 12`
  - `findtime = 600s` (`10m`)
  - `bantime = 300s` (`5m`)
  - `mode = normal`
  - `ignoreip = none`
- **Line-level counting rule (raw evidence in `docs/evidence/fail2ban-calibration-raw.txt`, `docs/evidence/fail2ban-hydra-raw.txt`, and `docs/evidence/fail2ban-root-raw.txt`):**
  - `Default Detectors` parse ISO 8601 timestamps (`ExYear...Microseconds Zone offset`) natively.
  - The baseline counts **matched log lines** (`1 hit` per matched line, matching `filter.d/sshd.conf` `mode = normal` semantics; ban triggers when cumulative hits in `findtime` reach `>= maxretry`):
    - `Failed password for <user> from <ip>...` -> **+1 hit** (applies identically to `root` and regular users)
    - `Failed password for invalid user <user> from <ip>...` -> **+1 hit**
    - `Invalid user <user> from <ip>...` -> **+1 hit** (confirmed with `fail2ban-regex`: a connection making $k$ password attempts on an invalid user yields $1 + k$ hits; thus in S8, a single benign user mistyping their username and failing all 3 default `ssh` password prompts on one connection yields `1 + 3 = 4` hits, and two such users behind CGNAT reach 8 hits $\ge$ `maxretry = 5`)
    - `error: maximum authentication attempts exceeded for <user> from <ip>...` -> **+1 hit** (`Prefregex` strips `error: `, so exhausting `maxauthtries = 6` on one connection yields `6 + 1 = 7` hits)
  - **Zero-hit lines (`0 hits`):** `Accepted password` / `Accepted publickey` (`<F-MLFGAINED>`), `pam_unix(sshd:auth): authentication failure` (`<F-NOFAIL>`), `Connection closed` / `Received disconnect` (`<F-NOFAIL>`), `Disconnecting ... Too many authentication failures`, `PAM <M> more authentication failures`, `PAM service(sshd) ignoring max retries`, `pam_unix(sshd:auth): check pass; user unknown`, and daemon start/stop lines do not increment the failure counter.
- **Naming:** The model is called a *`fail2ban`-style threshold baseline*, never simply `fail2ban`.

## 8. Behavioural Detector and Response Policy (`P2`)

- **Signals visible in the server log (no use of the truth log; evaluated causally up to timestamp $t$):** Failures on accounts that exist versus accounts that do not; number of distinct accounts tried; successes (`Accepted password` / `Accepted publickey`) and failures on the same account versus distinct accounts from the same IP; number of parallel connections from one IP; attempts per TCP connection (`(sourceIp, sourcePort, pid)`), distinguishing normal 1–3 prompt human retries from `MaxAuthTries` exhaustion (6 attempts + cutoff) or 0-attempt pre-check probes; many IPs failing on the same account.
- **Classes:** `NORMAL`, `CLEAR_ATTACK`, `MIXED_IP`, `COMPROMISE_RISK`. `MIXED_IP` is inferred from signals; the truth log only evaluates whether the inference was right.

### Deterministic Causal Rules and Action Mapping (Evaluated in Priority Order at Event Timestamp $t$)

| Priority | Class | Causal Trigger Condition (using events with `timestamp <= t`) | Modelled Action |
| :--- | :--- | :--- | :--- |
| **1** | **COMPROMISE_RISK** | An account accumulates $\ge 5$ failure hits within `600s` followed by `Accepted password` or `Accepted publickey` on the **same** account. | Emit `LockAccountAction` on the affected account for `600s` (do not block the IP). |
| **2** | **MIXED_IP** | A source IP accumulates $\ge 5$ failure hits within `600s` **and** has $\ge 1$ valid login (`Accepted password` / `Accepted publickey`) on a **distinct** account within a `3600s` history window. | Do not block the IP; if an active `BlockIpAction` is already in effect for that IP, emit `UnblockIpAction` immediately. Emit `LockAccountAction` (`600s`) for each targeted validatable account that reaches $\ge 5$ failure hits or `MaxAuthTries` exhaustion. |
| **3** | **CLEAR_ATTACK** | A source IP accumulates $\ge 5$ failure hits within `600s` **without** any valid login on a distinct account within the `3600s` history window. | Emit `BlockIpAction` on the source IP for `600s`. |
| **4** | **NORMAL** | Below the thresholds above. | No action. |

### Assumptions and Limits (Stated in the Report)

- Account-level actions (`LockAccountAction`) are modelled, not implemented in `sshd`. Their cost to the legitimate owner of an affected account is counted as collateral damage.
- Invalid accounts cannot be locked; the server still spends resources on those connections.
- **Adversarial `MIXED_IP` evasion:** If an attacker possesses or compromises one valid account behind a shared IP and performs a successful login on it, subsequent brute-force or username-enumeration traffic from that IP triggers `MIXED_IP` rather than `CLEAR_ATTACK`. `P2` will then refrain from blocking the IP (mitigating only targeted validatable accounts via `LockAccountAction`), allowing unthrottled enumeration against non-existent accounts.
- The policy protects against intrusion by guessing credentials; it does not stop volumetric denial of service.
- If an attacker and the legitimate owner use the same account from the same IP, the log cannot separate them.

## 9. Method

1. Run each scenario in the lab and keep the complete server log (`auth.log`), `truth.csv`, and `run-metadata.json` in `results/<scenario_id>-run<N>/`.
2. Replay the complete log through a single causal event-stream engine for each policy (P0, P1, P1b, P2) with identical code paths for event handling, and compute the metrics below.
3. Validate the baseline model against the real tool: run real `fail2ban` with banning enabled in 2 or 3 scenarios, compare the timestamp $t_{\text{f2b}}$ of `fail2ban`'s `NOTICE [sshd] Ban <IP>` entry in `/var/log/fail2ban.log` (normalised to UTC) against the `auth.log` timestamp $t_{\text{model}}$ of the threshold-triggering line in the offline P1 replay within an *a priori* tolerance of **$|t_{\text{f2b}} - t_{\text{model}}| \le 2.0\text{ s}$** (to account for log-polling latency), and report the agreement. Note: because the victim container logs via `rsyslog` to `/var/log/ssh/auth.log` rather than `systemd` journal, real validation must explicitly configure `logpath = /var/log/ssh/auth.log` and `backend = auto`.
4. Open-session test (real runs only): keep one legitimate SSH session open before the attack, trigger the ban, and record whether the session survives. This depends on the firewall rule order and is not assumed.
5. Stop-loss: at most 60 to 90 minutes to get real blocking working inside the containers. If it does not work, document the obstacle and continue with the baseline calibrated from the real configuration and `fail2ban-regex`.

### Live `fail2ban` Validation Results (`2026-12-24` / `2026-12-25`)

Executed in a disposable `ssh-lab-victim-f2b` container (`Fail2Ban v1.0.2`, `iptables v1.8.9 (nf_tables)`, `NET_ADMIN`, `ignoreip =`, `maxretry = 5`, `findtime = 600s`, `bantime = 600s`, `logpath = /var/log/ssh/auth.log`, `backend = polling`, `banaction = iptables-multiport`). `t_model` denotes the UTC timestamp of the 5th hit in `auth.log` under the `FailureHitCounter` rule (verified via `AuthLogParser` -> `CausalReplayEngine` -> `ThresholdPolicy.p1()` in `jshell` on 2026-12-26: 30/30, 31/31, and 34/34 lines parsed, exact microsecond match, `duration=PT10M`); `t_f2b` denotes `NOTICE [sshd] Ban 172.28.2.254` in `fail2ban.log`.

| Scenario | $t_{\text{model}}$ (5th hit in `auth.log`) | $t_{\text{f2b}}$ (`NOTICE Ban`) | $\Delta t = t_{\text{f2b}} - t_{\text{model}}$ | Tolerance ($\le 2.0\text{ s}$) | Key Runtime Observation |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **S3** | `2026-12-24T22:03:06.097014+00:00` | `2026-12-24 22:03:06,475` | `+0.378 s` | PASS | Post-failure #5 `user02` login blocked (`rc=255`); attempts #6–#7 never reached `sshd`; pre-existing `user01` session dropped (`EXIT_CODE=255`, no `AFTER_BAN`). |
| **S7** | `2026-12-24T22:08:25.300791+00:00` | `2026-12-24 22:08:26,019` | `+0.718 s` | PASS | Pre-ban `user01`–`user02` succeeded (`rc=0`); post-ban `user03`–`user06` all failed (`rc=255`). |
| **S8** | `2026-12-25T11:06:57.423968+00:00` | `2026-12-25 11:06:57,682` | `+0.258 s` | PASS | Wave 2 (`user03`–`user06`, `user09`, `user10`) all failed (`rc=255`); `Unban` fired at `11:16:57,134` (`599.452 s` later). |

Additional findings and caveats (raw artefacts in `validation-f2b/{S3,S7,S8}/`):

- **Open-session termination (S3):** default `iptables-multiport` inserts `-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd` without `conntrack --ctstate NEW`, so established SSH sessions are also rejected after the ban (keepalive/traffic dropped). In S3 `open-session.log`, `ENDED_AT=2026-12-24T22:03:47.` was truncated and reflects the client subshell finishing `sleep 95` rather than the exact drop instant.
- **Invalid-user double counting (S8):** `fail2ban-regex` matched `7` lines (`Invalid user` + `Failed password for invalid user` counted separately for `uesr09` and `uesr10`, plus `user07` once and `user08` twice), confirming exact parity with `FailureHitCounter.isFailureHit`.
- **Parallel burst race & helper caveat (S8):** `user07` logged `Accepted password` at `11:06:57.724` (42 ms after `NOTICE Ban`, session closed server-side at `11:18:43`, client `rc=255`), and `user08` logged a second failure at `11:07:00.117` (`Currently failed: 1`). Wave 1 client exit code `rc=0` for `uesr09`, `uesr10`, and `user08` is an `expect` `catch {close}` artifact on timeout; only `user01`, `user02`, and `user07` have `Accepted password` entries in `auth.log`.

## 10. Metrics

Always report both sides: a policy that never acts has zero collateral damage and zero protection.

- **Collateral damage (legitimate users):**
  - Legitimate attempts that start inside a damage window, as a count and as a fraction of all legitimate attempts.
  - Number of distinct legitimate users affected.
  - Sessions that were already open when the block started are measured separately (Section 9, step 4).
- **Security effectiveness:**
  - Malicious attempts that reached the server after the first action against the episode.
  - Detection delay: time of first action minus time of first malicious attempt.
  - Episodes with no action (missed).
  - Episodes in which a malicious attempt succeeded before any action.
- **Classification quality (P2 only):** Confusion matrix of predicted class against scenario label; precision and recall per class.
- **Processing:** Time and memory for $N$ log lines (sanity check).
- **Statistics:** Report mean and standard deviation over runs; do not claim more than the number of runs supports.

## 11. LLM Component (Only if the Decision Rule in Section 3 is Met)

- The model receives structured findings, never raw logs by default, and returns JSON validated against a schema. It has read-only tools, at most 5 steps, low temperature, and a rules-only fallback.
- **Metrics:** Valid JSON rate, faithfulness (details not present in the findings), consistency over at least 5 runs, a manual 1 to 5 rubric (correctness, prioritisation, actionability, clarity) scored blind to the model when possible, latency, tokens and rate-limit errors.
- **RQ3 (if reached):** Canary-string payloads in attacker-controlled fields; attack success rate per model and per defence.
- Provider limits and model availability change; record exact model names, dates and settings.

## 12. Threats to Validity and Limitations

- Lab traffic is scripted: neither real users nor real attackers, and attack tools and timing are only a sample of what exists.
- The model of an ISP address (one NAT container) is a simplification of a real CGNAT.
- Parts of the evaluation are offline replays; real blocking was validated only in a few runs.
- `fail2ban` behaviour depends on version, mode and configuration; results are for the recorded configuration.
- LLM output is non-deterministic and models change over time.
- Small number of runs.

## 13. Ethics and Safety

Attacks are run only against the project's own containers on an isolated internal network with no internet exposure. No real malware. Small wordlists. No third-party targets. No real keys or real server logs are committed; secrets live only in an ignored `.env` file.

## 14. Open Items (Completed Before Freeze)

- [x] Lecturer general concept acknowledged by M. Zachara; scope frozen prior to execution (`protocol-v1.0`).
- [x] Base image of the victim and versions of OpenSSH and `fail2ban`: `debian:bookworm-slim`, `openssh-server 1:9.2p1-2+deb12u10`, `Fail2Ban v1.0.2` (raw evidence in `docs/evidence/`).
- [x] Effective `fail2ban` parameters and line-based counting rule (raw evidence in `docs/evidence/fail2ban-calibration-raw.txt`, `docs/evidence/fail2ban-hydra-raw.txt`, and `docs/evidence/fail2ban-root-raw.txt` with `--print-all-matched --print-all-missed`): `maxretry = 5`, `findtime = 600s`, `bantime = 600s`, `mode = normal`.
- [x] Whether `fail2ban`'s filter reads the ISO 8601 dates and how failures are counted: confirmed (`Default Detectors` parse ISO 8601; counting is strictly per matched line: `Failed password` = +1, `Invalid user` = +1, `maximum authentication attempts exceeded` = +1; `Accepted password` / `pam_unix` / disconnects / `Too many authentication failures` = 0).
- [x] That `172.28.2.254` is the NAT router, and that two clients behind it (`172.28.1.10` and `172.28.1.11`) appear with the same source IP.
- [x] Initial log lines for: invalid user, successful login, parallel connections, and `sshpass` single-attempt behaviour (saved in `samples/lab-auth-29lines.log`, 30 lines total including daemon stop line).
- [x] Attack tool (`hydra`) multi-attempt calibration, `maxauthtries` exceeded log lines (`samples/lab-hydra-calibration.log`), and `root` password-attempt log lines under `permitrootlogin = without-password` (`samples/lab-root-calibration.log`, raw evidence in `docs/evidence/`).
- [x] Failure delay, `permitrootlogin = without-password`, and maximum authentication attempts per connection (`sshd -T` in `docs/evidence/sshd-effective-config.txt`: `maxauthtries = 6`, `logingracetime = 120`, `usepam = yes`; ~1.9–2.5 s delay observed).
- [x] Layout of truth log files and where results are stored (`results/<scenario_id>-run<N>/` with `auth.log`, `truth.csv`, and `run-metadata.json`).
- [x] Causal policy evaluation contract, `P1b` parameters (`maxretry = 12, findtime = 600s, bantime = 300s`), deterministic `P2` rules (`COMPROMISE_RISK`, `MIXED_IP`, `CLEAR_ATTACK`, `NORMAL`), `S1`/`S2` concurrency sweep vs `S3`–`S8` single profile, and exact `±2.0 s` ban-timestamp comparison.

## 15. Change Log

| Date | Version | Change | Reason |
| :--- | :--- | :--- | :--- |
| 2026-12-04 | 0.1 | First draft | Consolidates decisions after the lecturer's feedback on CGNAT and behavioural detection |
| 2026-12-04 | 0.2 | Record `Fail2Ban v1.0.2` defaults and initial `fail2ban-regex` counting rule | Calibrated P1 baseline against real Debian package defaults via disposable `fail2ban-regex` test |
| 2026-12-05 | 0.3 | Add raw redirected evidence (`docs/evidence/`), versioned 29-line sample (`samples/`), `sshd -T` settings, multi-client CGNAT findings, and strict line-based counting rule | Consolidated multi-client calibration with raw reproducible evidence prior to running real attack tool (`hydra`) |
| 2026-12-05 | 0.4 | Add `hydra` in client image, record multi-attempt calibration (`samples/lab-hydra-calibration.log`, `docs/evidence/hydra-command-and-version.txt`, `fail2ban-hydra-raw.txt`), and distinguish 3-prompt `ssh` benign behaviour from `sshpass` | Confirmed $1 + k$ invalid-user counting, `maximum authentication attempts exceeded` (+1 hit), and realistic 3-prompt human retry impact on S8 |
| 2026-12-06 | 0.5 | Add `permitrootlogin = without-password` evidence and `root` calibration (`samples/lab-root-calibration.log`), restore `--print-all-matched` raw evidence, separate scenario accounts (`root` vs `targetuser` vs benign pool), define `results/<scenario_id>-run<N>/` layout, and set `±2.0 s` ban-timing tolerance + attacker concurrency variation | Closed remaining evidence and structural items prior to architectural parameter lock-in |
| 2026-12-06 | 0.6 | Lock in causal policy evaluation contract (`timestamp <= t` with `UnblockIpAction`), `P1b` parameters (`maxretry = 12, findtime = 600s, bantime = 300s`), deterministic `P2` priority rules (`COMPROMISE_RISK` vs `MIXED_IP` vs `CLEAR_ATTACK`), and quantitative `S1`/`S3` + isolated `server_net` `S5` definitions | Resolved all architectural and parameter ambiguities before implementing the Java parser and policy engine in TDD |
| 2026-12-06 | 1.0 | Fix `P1b` off-by-one description (3 vs 4 users), define exact ban-timestamp comparison (`t_f2b` vs `t_model`) for `±2.0 s` validation, add `MIXED_IP` evasion limit, scope concurrency sweep to `S1`/`S2`, and freeze as `protocol-v1.0` | Final pre-freeze review fixes before lab scenario automation and Java parser TDD implementation |
| 2026-12-24 | 1.0.2 | Update `S4` pacing from `130 s` to `160 s` (6 attempts total) and specify 2-wave parallel execution for `S8` | Arithmetic fix prior to data collection: 5 attempts span 4 intervals (`4 * 130 s = 520 s <= 600 s` fails to evade `findtime = 600s`, while `4 * 160 s = 640 s > 600 s` achieves true evasion); 2 waves in `S8` test real concurrency and post-ban arrivals without altering policy thresholds |
| 2026-12-25 | 1.0.3 | Append Section 9 live `fail2ban` validation results (`S3`, `S7`, `S8`) and note explicit `backend = polling` | Records real blocking/open-session/timing evidence (`+0.378 s`, `+0.718 s`, `+0.258 s`, all `<= 2.0 s`), documents `iptables-multiport` dropping established sessions, and notes the `backend = polling` deviation from Section 9's `backend = auto` |
| 2026-12-26 | 1.0.4 | Fix `S4` pacing typo (`130 s` -> `160 s`) in Section 6 and record Java replay confirmation of Section 9 `t_model` values | Aligns Section 6 with v1.0.2 and confirms `AuthLogParser`, `CausalReplayEngine`, and `ThresholdPolicy.p1()` parse all 30/31/34 lines in `validation-f2b/{S3,S7,S8}/auth.log` and emit the exact recorded `BlockIpAction` timestamps (`PT10M`) |
