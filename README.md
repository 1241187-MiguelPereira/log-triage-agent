# log-triage-agent

SSH log triage tool: deterministic detection (brute force, user enumeration, root login attempts) plus an AI-assisted report.

> Work in progress.

## Quick start

```bash
mvn verify                                   # compile, test, coverage
java -jar target/log-triage-agent.jar samples/auth.sample.log
```
