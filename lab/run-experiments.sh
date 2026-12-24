#!/usr/bin/env bash
set -euo pipefail

DOCKER="${DOCKER:-sudo docker}"
COMPOSE="$DOCKER compose -f lab/docker-compose.yml"
RESULTS_DIR="${RESULTS_DIR:-results}"
REPS="${REPS:-5}"
MODE="${1:-smoke}"
TARGET_IP="172.28.2.10"
NAT_IP="172.28.2.254"

mkdir -p "$RESULTS_DIR"

now_utc() {
  date -u +"%Y-%m-%dT%H:%M:%S.%6NZ"
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

prepare_clients() {
  for c in lab-client lab-client-2; do
    $DOCKER exec -i "$c" sh -c 'cat > /tmp/ssh_prompts.exp && chmod +x /tmp/ssh_prompts.exp' <<'EXP'
#!/usr/bin/expect -f
set timeout 30
set host [lindex $argv 0]
set user [lindex $argv 1]
set passwords [lrange $argv 2 end]
set idx 0
set max_pw [llength $passwords]

spawn -noecho ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
                  -o LogLevel=ERROR -o ConnectTimeout=5 \
                  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
                  -o NumberOfPasswordPrompts=3 "${user}@${host}" "exit"

expect {
    -re "(?i)password:" {
        if {$idx < $max_pw} {
            send -- "[lindex $passwords $idx]\r"
            incr idx
            exp_continue
        } else {
            catch {close}
            exit 1
        }
    }
    eof {
        if {[catch {wait} result] || [llength $result] < 4} {
            exit 1
        }
        set code [lindex $result 3]
        if {$code eq ""} { set code 1 }
        exit $code
    }
    timeout {
        catch {close}
        exit 124
    }
}
EXP
    $DOCKER exec "$c" sh -c '
      i=1; while [ "$i" -le 60 ]; do printf "wrongpass%02d\n" "$i"; i=$((i+1)); done > /tmp/words60.txt
      i=1; while [ "$i" -le 30 ]; do printf "enum%02d\n" "$i"; i=$((i+1)); done > /tmp/enum_users.txt
    '
  done

  VICTIM_DIGEST="$($DOCKER inspect --format='{{.Image}}' lab-victim)"
  CLIENT_DIGEST="$($DOCKER inspect --format='{{.Image}}' lab-client)"
  OPENSSH_VER="$($DOCKER exec lab-victim dpkg-query -W -f='${Package} ${Version}' openssh-server | tr -d '\r' || true)"
  HYDRA_VER="$({ $DOCKER exec lab-client hydra -h 2>&1 || true; } | grep -m1 '^Hydra ' | tr -d '\r' || true)"
  JAVA_VER="$({ java -version 2>&1 || true; } | head -n 1 | tr -d '\r' || true)"
  SERVER_NET="$($DOCKER network ls --format '{{.Name}}' | grep -m1 'server_net$' || true)"

  if [ -z "$SERVER_NET" ]; then
    echo "[error] Docker network ending in server_net not found." >&2
    exit 1
  fi

  echo "[info] Ready | server_net=$SERVER_NET | $OPENSSH_VER | $HYDRA_VER"
}

reset_victim_log() {
  $COMPOSE stop victim >/dev/null
  $COMPOSE rm -f victim >/dev/null
  sudo touch lab/output/auth.log
  sudo truncate -s 0 lab/output/auth.log
  $COMPOSE up -d --no-deps victim >/dev/null
  for _ in $(seq 1 40); do
    if $DOCKER exec lab-victim sh -c 'grep -q "Server listening" /var/log/ssh/auth.log' 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "[warn] sshd Server listening line not seen yet; continuing."
}

init_run_dir() {
  local run_dir="$1"
  local scenario="$2"
  local config="$3"
  local run_idx="$4"
  local seed="$5"
  local threads_json="$6"

  rm -rf "$run_dir"
  mkdir -p "$run_dir"
  echo "timestamp,actor,actor_type,scenario_id,client_container,public_ip,account,intended_outcome,observed_outcome,prompt_attempts" > "$run_dir/truth.csv"

  cat > "$run_dir/run-metadata.json" <<JSON
{
  "scenario_id": "$(json_escape "$scenario")",
  "config_id": "$(json_escape "$config")",
  "run_index": ${run_idx},
  "seed": ${seed},
  "hydra_tasks": ${threads_json},
  "threads": ${threads_json},
  "recorded_at_utc": "$(now_utc)",
  "victim_image_id": "$(json_escape "$VICTIM_DIGEST")",
  "client_image_id": "$(json_escape "$CLIENT_DIGEST")",
  "openssh_version": "$(json_escape "$OPENSSH_VER")",
  "hydra_version": "$(json_escape "$HYDRA_VER")",
  "java_version": "$(json_escape "$JAVA_VER")"
}
JSON
}

finalize_run_dir() {
  local run_dir="$1"
  sleep 2
  sudo cp lab/output/auth.log "$run_dir/auth.log"
  sudo chown "$USER:$USER" "$run_dir/auth.log"
  sudo chmod 644 "$run_dir/auth.log"
  local auth_lines truth_lines
  auth_lines="$(wc -l < "$run_dir/auth.log")"
  truth_lines="$(( $(wc -l < "$run_dir/truth.csv") - 1 ))"
  echo "[done] $run_dir | auth.log=${auth_lines} lines | truth.csv=${truth_lines} records"
}

append_truth() {
  local csv="$1" ts="$2" actor="$3" actor_type="$4" scen="$5" container="$6" pub_ip="$7" acct="$8" intended="$9" observed="${10}" prompts="${11}"
  printf "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n" \
    "$ts" "$actor" "$actor_type" "$scen" "$container" "$pub_ip" "$acct" "$intended" "$observed" "$prompts" >> "$csv"
}

run_expect_ssh() {
  local csv="$1" container="$2" client_label="$3" actor="$4" actor_type="$5" scen="$6" pub_ip="$7" user="$8" intended="$9"
  shift 9
  local prompts="$#"
  local ts rc=0
  ts="$(now_utc)"
  $DOCKER exec "$container" /tmp/ssh_prompts.exp "$TARGET_IP" "$user" "$@" >/dev/null 2>&1 || rc=$?
  local observed="SUCCESS"
  if [ "$rc" -ne 0 ]; then
    observed="FAILURE"
  fi
  append_truth "$csv" "$ts" "$actor" "$actor_type" "$scen" "$client_label" "$pub_ip" "$user" "$intended" "$observed" "$prompts"
}

run_sshpass_attempt() {
  local csv="$1" container="$2" client_label="$3" actor="$4" actor_type="$5" scen="$6" pub_ip="$7" user="$8" pass="$9" intended="${10}"
  local ts rc=0
  ts="$(now_utc)"
  $DOCKER exec "$container" sshpass -p "$pass" ssh \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o ConnectTimeout=5 -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 "${user}@${TARGET_IP}" "exit" >/dev/null 2>&1 || rc=$?
  local observed="SUCCESS"
  if [ "$rc" -ne 0 ]; then
    observed="FAILURE"
  fi
  append_truth "$csv" "$ts" "$actor" "$actor_type" "$scen" "$client_label" "$pub_ip" "$user" "$intended" "$observed" "1"
}

run_hydra_logged() {
  local csv="$1" scen="$2" default_account="$3"
  shift 3
  local count=0
  local start_ts
  start_ts="$(now_utc)"
  local raw_log
  raw_log="$(mktemp)"

  while IFS= read -r raw_line; do
    local line="${raw_line%$'\r'}"
    printf '%s\n' "$line" >> "$raw_log"
    if [[ "$line" == *"[ATTEMPT]"* ]]; then
      local acct="$default_account"
      if [[ "$line" =~ login\ \"([^\"]+)\" ]]; then
        acct="${BASH_REMATCH[1]}"
      fi
      append_truth "$csv" "$(now_utc)" "attacker1" "ATTACKER" "$scen" "client-test" "$NAT_IP" "$acct" "FAILURE" "FAILURE" "1"
      count=$((count + 1))
    fi
  done < <($DOCKER exec lab-client "$@" 2>&1 || true)

  if [ "$count" -eq 0 ]; then
    echo "[warn] No [ATTEMPT] lines parsed for $scen; Hydra output was:" >&2
    head -n 20 "$raw_log" >&2
    append_truth "$csv" "$start_ts" "attacker1" "ATTACKER" "$scen" "client-test" "$NAT_IP" "$default_account" "FAILURE" "FAILURE" "1"
  fi
  rm -f "$raw_log"
}

run_s1() {
  local tasks="$1" run_idx="$2"
  local cfg="S1-t${tasks}"
  local dir="${RESULTS_DIR}/${cfg}-run${run_idx}"
  echo "[start] ${cfg}-run${run_idx}"
  reset_victim_log
  init_run_dir "$dir" "S1" "$cfg" "$run_idx" "$((1000 + tasks * 10 + run_idx))" "$tasks"
  run_hydra_logged "$dir/truth.csv" "S1" "root" hydra -I -l root -P /tmp/words60.txt -t "$tasks" -f -V "ssh://${TARGET_IP}"
  finalize_run_dir "$dir"
}

run_s2() {
  local tasks="$1" run_idx="$2"
  local cfg="S2-t${tasks}"
  local dir="${RESULTS_DIR}/${cfg}-run${run_idx}"
  echo "[start] ${cfg}-run${run_idx}"
  reset_victim_log
  init_run_dir "$dir" "S2" "$cfg" "$run_idx" "$((2000 + tasks * 10 + run_idx))" "$tasks"
  run_hydra_logged "$dir/truth.csv" "S2" "enum" hydra -I -L /tmp/enum_users.txt -p wrongpass1 -t "$tasks" -V "ssh://${TARGET_IP}"
  finalize_run_dir "$dir"
}

run_s3() {
  local run_idx="$1"
  local dir="${RESULTS_DIR}/S3-run${run_idx}"
  echo "[start] S3-run${run_idx} (~2.4 min)"
  reset_victim_log
  init_run_dir "$dir" "S3" "S3" "$run_idx" "$((3000 + run_idx))" "1"
  for i in $(seq 1 12); do
    local start_s elapsed sleep_s ts
    start_s="$(date +%s)"
    ts="$(now_utc)"
    $DOCKER exec lab-client hydra -I -l root -p "wrongpass${i}" -t 1 -f "ssh://${TARGET_IP}" >/dev/null 2>&1 || true
    append_truth "$dir/truth.csv" "$ts" "attacker1" "ATTACKER" "S3" "client-test" "$NAT_IP" "root" "FAILURE" "FAILURE" "1"
    if [ "$i" -lt 12 ]; then
      elapsed="$(( $(date +%s) - start_s ))"
      sleep_s="$(( 12 - elapsed ))"
      if [ "$sleep_s" -gt 0 ]; then sleep "$sleep_s"; fi
    fi
  done
  finalize_run_dir "$dir"
}

run_s4() {
  local run_idx="$1"
  local dir="${RESULTS_DIR}/S4-run${run_idx}"
  echo "[start] S4-run${run_idx} (~13.4 min; 160 s spacing)"
  reset_victim_log
  init_run_dir "$dir" "S4" "S4" "$run_idx" "$((4000 + run_idx))" "1"
  for i in $(seq 1 6); do
    local start_s elapsed sleep_s
    start_s="$(date +%s)"
    run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S4" "$NAT_IP" "targetuser" "wrongpass${i}" "FAILURE"
    if [ "$i" -lt 6 ]; then
      elapsed="$(( $(date +%s) - start_s ))"
      sleep_s="$(( 160 - elapsed ))"
      if [ "$sleep_s" -gt 0 ]; then sleep "$sleep_s"; fi
    fi
  done
  finalize_run_dir "$dir"
}

run_s5() {
  local run_idx="$1"
  local dir="${RESULTS_DIR}/S5-run${run_idx}"
  echo "[start] S5-run${run_idx}"
  reset_victim_log
  init_run_dir "$dir" "S5" "S5" "$run_idx" "$((5000 + run_idx))" "null"
  local ips=("172.28.2.20" "172.28.2.21" "172.28.2.22")
  for round in 1 2 3; do
    for idx in 0 1 2; do
      local ip="${ips[$idx]}"
      local cname="s5-client-$((idx + 1))"
      local ts rc=0
      ts="$(now_utc)"
      $DOCKER run --rm --network "$SERVER_NET" --ip "$ip" ssh-lab-client \
        sshpass -p "distwrong_${round}_${idx}" ssh \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        -o ConnectTimeout=5 -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=1 "targetuser@${TARGET_IP}" "exit" >/dev/null 2>&1 || rc=$?
      local observed="SUCCESS"
      if [ "$rc" -ne 0 ]; then observed="FAILURE"; fi
      append_truth "$dir/truth.csv" "$ts" "attacker$((idx + 1))" "ATTACKER" "S5" "$cname" "$ip" "targetuser" "FAILURE" "$observed" "1"
    done
  done
  finalize_run_dir "$dir"
}

run_s6() {
  local run_idx="$1"
  local dir="${RESULTS_DIR}/S6-run${run_idx}"
  echo "[start] S6-run${run_idx}"
  reset_victim_log
  init_run_dir "$dir" "S6" "S6" "$run_idx" "$((6000 + run_idx))" "null"
  for i in $(seq 1 6); do
    run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S6" "$NAT_IP" "targetuser" "wrongpass${i}" "FAILURE"
    sleep 1
  done
  run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S6" "$NAT_IP" "targetuser" "targetpass123" "SUCCESS"
  finalize_run_dir "$dir"
}

run_s7() {
  local run_idx="$1"
  local dir="${RESULTS_DIR}/S7-run${run_idx}"
  echo "[start] S7-run${run_idx}"
  reset_victim_log
  init_run_dir "$dir" "S7" "S7" "$run_idx" "$((7000 + run_idx))" "null"

  # 1. Histórico legítimo antes do ataque (client-test-2)
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user01" "BENIGN" "S7" "$NAT_IP" "user01" "SUCCESS" "benignpass01"
  sleep 1
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user02" "BENIGN" "S7" "$NAT_IP" "user02" "SUCCESS" "benignpass02"

  # 2. Rajada inicial do atacante (6 falhas em targetuser -> ativa P1 e P2)
  for i in $(seq 1 6); do
    run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S7" "$NAT_IP" "targetuser" "wrongpass${i}" "FAILURE"
  done

  # 3. Utilizadores benignos misturados com o resto do ataque (total >= 12 hits -> ativa também P1b)
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user03" "BENIGN" "S7" "$NAT_IP" "user03" "SUCCESS" "benignpass03"
  run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S7" "$NAT_IP" "targetuser" "wrongpass7" "FAILURE"
  run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S7" "$NAT_IP" "s7enum01" "wrongpass8" "FAILURE"
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user04" "BENIGN" "S7" "$NAT_IP" "user04" "SUCCESS" "benignpass04"
  run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S7" "$NAT_IP" "s7enum02" "wrongpass9" "FAILURE"
  run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S7" "$NAT_IP" "targetuser" "wrongpass10" "FAILURE"
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user05" "BENIGN" "S7" "$NAT_IP" "user05" "SUCCESS" "benignpass05"
  run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S7" "$NAT_IP" "targetuser" "wrongpass11" "FAILURE"
  run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S7" "$NAT_IP" "targetuser" "wrongpass12" "FAILURE"
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user06" "BENIGN" "S7" "$NAT_IP" "user06" "SUCCESS" "benignpass06"
  run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S7" "$NAT_IP" "targetuser" "wrongpass13" "FAILURE"
  run_sshpass_attempt "$dir/truth.csv" "lab-client" "client-test" "attacker1" "ATTACKER" "S7" "$NAT_IP" "targetuser" "wrongpass14" "FAILURE"

  # 4. Utilizadores benignos finais (incluindo 1 erro de password humano antes de acertar)
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user07" "BENIGN" "S7" "$NAT_IP" "user07" "SUCCESS" "benignpass07"
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user08" "BENIGN" "S7" "$NAT_IP" "user08" "SUCCESS" "typo1" "benignpass08"
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user09" "BENIGN" "S7" "$NAT_IP" "user09" "SUCCESS" "benignpass09"
  run_expect_ssh "$dir/truth.csv" "lab-client-2" "client-test-2" "user10" "BENIGN" "S7" "$NAT_IP" "user10" "SUCCESS" "benignpass10"

  finalize_run_dir "$dir"
}

run_s8() {
  local run_idx="$1"
  local dir="${RESULTS_DIR}/S8-run${run_idx}"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  echo "[start] S8-run${run_idx} (2 parallel waves)"
  reset_victim_log
  init_run_dir "$dir" "S8" "S8" "$run_idx" "$((8000 + run_idx))" "null"

  # Vaga 1 (6 ligações em paralelo): 0 + 0 + 1 + 4 + 4 + 2 = 11 hits (>= P1=5, < P1b=12)
  run_expect_ssh "$tmp_dir/w1_01.part" "lab-client"   "client-test"   "user01" "BENIGN" "S8" "$NAT_IP" "user01" "SUCCESS" "benignpass01" &
  run_expect_ssh "$tmp_dir/w1_02.part" "lab-client-2" "client-test-2" "user02" "BENIGN" "S8" "$NAT_IP" "user02" "SUCCESS" "benignpass02" &
  run_expect_ssh "$tmp_dir/w1_03.part" "lab-client"   "client-test"   "user07" "BENIGN" "S8" "$NAT_IP" "user07" "SUCCESS" "typo1" "benignpass07" &
  run_expect_ssh "$tmp_dir/w1_04.part" "lab-client-2" "client-test-2" "user09" "BENIGN" "S8" "$NAT_IP" "uesr09" "SUCCESS" "benignpass09" "typo2" "typo3" &
  run_expect_ssh "$tmp_dir/w1_05.part" "lab-client"   "client-test"   "user10" "BENIGN" "S8" "$NAT_IP" "uesr10" "SUCCESS" "benignpass10" "typo2" "typo3" &
  run_expect_ssh "$tmp_dir/w1_06.part" "lab-client-2" "client-test-2" "user08" "BENIGN" "S8" "$NAT_IP" "user08" "SUCCESS" "typo1" "typo2" "benignpass08" &
  wait

  # Margem curta para garantir que todas as chegadas da Vaga 2 caem após o ban da P1
  sleep 2

  # Vaga 2 (6 ligações em paralelo): chegam já dentro da janela de bloqueio da P1
  run_expect_ssh "$tmp_dir/w2_01.part" "lab-client"   "client-test"   "user03" "BENIGN" "S8" "$NAT_IP" "user03" "SUCCESS" "benignpass03" &
  run_expect_ssh "$tmp_dir/w2_02.part" "lab-client-2" "client-test-2" "user04" "BENIGN" "S8" "$NAT_IP" "user04" "SUCCESS" "benignpass04" &
  run_expect_ssh "$tmp_dir/w2_03.part" "lab-client"   "client-test"   "user05" "BENIGN" "S8" "$NAT_IP" "user05" "SUCCESS" "benignpass05" &
  run_expect_ssh "$tmp_dir/w2_04.part" "lab-client-2" "client-test-2" "user06" "BENIGN" "S8" "$NAT_IP" "user06" "SUCCESS" "benignpass06" &
  run_expect_ssh "$tmp_dir/w2_05.part" "lab-client-2" "client-test-2" "user09" "BENIGN" "S8" "$NAT_IP" "user09" "SUCCESS" "benignpass09" &
  run_expect_ssh "$tmp_dir/w2_06.part" "lab-client"   "client-test"   "user10" "BENIGN" "S8" "$NAT_IP" "user10" "SUCCESS" "benignpass10" &
  wait

  cat "$tmp_dir"/*.part | sort -t, -k1,1 >> "$dir/truth.csv"
  rm -rf "$tmp_dir"

  finalize_run_dir "$dir"
}

prepare_clients

case "$MODE" in
  smoke)
    run_s7 1
    run_s8 1
    run_s1 16 1
    ;;
  must-fast)
    for r in $(seq 1 "$REPS"); do run_s7 "$r"; done
    for r in $(seq 1 "$REPS"); do run_s8 "$r"; done
    for t in 16 4; do
      for r in $(seq 1 "$REPS"); do run_s1 "$t" "$r"; done
    done
    for t in 16 4 1; do
      for r in $(seq 1 "$REPS"); do run_s2 "$t" "$r"; done
    done
    ;;
  must-slow)
    for r in $(seq 1 "$REPS"); do run_s3 "$r"; done
    for r in $(seq 1 "$REPS"); do run_s1 1 "$r"; done
    ;;
  should-fast)
    for r in $(seq 1 "$REPS"); do run_s6 "$r"; done
    for r in $(seq 1 "$REPS"); do run_s5 "$r"; done
    ;;
  s4)
    for r in $(seq 1 "$REPS"); do run_s4 "$r"; done
    ;;
  all)
    "$0" must-fast
    "$0" must-slow
    "$0" should-fast
    "$0" s4
    ;;
  *)
    echo "Usage: $0 {smoke|must-fast|must-slow|should-fast|s4|all}"
    exit 1
    ;;
esac
