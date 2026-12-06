# log-triage-agent

SSH log triage tool: deterministic detection (brute force, user enumeration, root login attempts) plus an AI-assisted report.

> Work in progress.

## Quick start

```bash
mvn verify                                   # compile, test, coverage
java -jar target/log-triage-agent.jar samples/lab-auth-29lines.log
```
## CGNAT Lab Environment

Isolated two-subnet Docker topology simulating Carrier-Grade NAT (`172.28.1.0/24` -> `nat-router` (`172.28.2.254`) -> `victim` (`172.28.2.10`)). Logs are written to `lab/output/auth.log` (uses `:Z` volume label for Fedora SELinux).

```bash
# Start lab in background
docker compose -f lab/docker-compose.yml up -d --build

# Trigger test SSH connection through NAT router
docker exec -it lab-client ssh -o StrictHostKeyChecking=no miguel@172.28.2.10

# Stop and remove containers/networks
docker compose -f lab/docker-compose.yml down
```
