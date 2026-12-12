#!/usr/bin/env bash
# D-26 조치 통합 테스트: PostgreSQL 16 primary + streaming standby(Patroni 없음)를 docker로 띄워 실제 fix·check를 실행한다.
#
# 확인 항목
#   1. 기준값이 없으면 변경 없이 종료 코드 2.
#   2. 미리보기는 바꾸지 않고, log_statement=ddl 계획에 consent_required=true와 consent_flag를 담는다.
#   3. 동의 없이 --apply하면 consent_required로 거부하고 아무것도 바꾸지 않는다(종료 코드 2).
#   4. 동의하면 적용하고 점검 양호(primary는 logging_collector=on). 값은 standby로 복제되지 않는다.
#   5. 동의가 필요 없는 계획은 consent_required=false.
#   6. standby(logging_collector=off)에서 재시작이 필요한 설정은 바꾸지 않고 pending_restart 안내, 결과 incomplete.
#      reload 가능한 설정은 그 노드에 적용된다.
#   7. 백업 ID로 롤백하면 노드마다 원래 값으로 돌아간다.
#
# 실행: bash tests/integration/run_d26_integration.sh   (docker 필요, postgres:16 이미지를 내려받음)
#       docker가 /usr/local/bin에 있는 관리 VM에서 sudo로 실행할 때:
#       sudo env "PATH=$PATH" bash tests/integration/run_d26_integration.sh
set -euo pipefail
HERE=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
IMAGE=cce-dbms-pg-fix-test
NET=cce-dbms-fix26-net
PRIMARY=cce-pg26-primary
STANDBY=cce-pg26-standby
DATA=/var/lib/postgresql/data
FAILED=0
CONSENT=--accept-access-impact
AUDIT='{"D-26":{"required_settings":{"log_connections":"on","log_disconnections":"on","log_statement":"ddl"}}}'
NO_CONSENT='{"D-26":{"required_settings":{"log_connections":"on"}}}'
WITH_RESTART='{"D-26":{"required_settings":{"log_connections":"on","log_statement":"ddl","logging_collector":"on"}}}'

secret() { python3 -c 'import secrets; print(secrets.token_hex(16))'; }
REPL_PASSWORD=$(secret)

cleanup() {
    docker rm -f "$PRIMARY" "$STANDBY" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

sql() { docker exec "$1" runuser -u postgres -- psql -XqAt -h /var/run/postgresql -d postgres -c "$2"; }
auto_count() {
    sql "$1" "SELECT count(*) FROM pg_file_settings WHERE name = '$2' AND sourcefile LIKE '%postgresql.auto.conf'"
}
field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"; }
contains() {
    python3 -c 'import json,sys
try:
    print("yes" if sys.argv[3] in str(json.loads(sys.argv[1]).get(sys.argv[2], "")) else "no")
except ValueError:
    print("no")' "$1" "$2" "$3"
}

expect() {
    local label=$1 actual=$2 expected=$3
    if [[ $actual == "$expected" ]]; then
        printf 'ok    %s\n' "$label"
    else
        printf 'FAIL  %s: %s (기대값 %s)\n' "$label" "$actual" "$expected"
        FAILED=1
    fi
}

run_fix() {
    # run_fix 노드 기준값JSON 인자... → OUT(결과 JSON), RC(종료 코드)
    local node=$1 baseline=$2; shift 2
    local env=()
    [[ -z $baseline ]] || env=(-e "ALBATROSS_CCE_BASELINE=$baseline")
    RC=0
    OUT=$(docker exec ${env[@]+"${env[@]}"} "$node" bash /repo/fix/D-26-fix.sh "$@" 2>/dev/null) || RC=$?
}

wait_ready() {
    local node=$1 i
    for i in $(seq 60); do
        if docker exec "$node" runuser -u postgres -- pg_isready -q -h /var/run/postgresql; then return 0; fi
        sleep 1
    done
    echo "$node가 준비되지 않았습니다." >&2
    exit 3
}

cleanup
docker build -q -t "$IMAGE" "$HERE" >/dev/null
docker network create "$NET" >/dev/null
# primary는 logging_collector=on(기동 인자), standby는 off. 재시작이 필요한 설정 처리를 standby에서 확인한다.
docker run -d --name "$PRIMARY" --hostname db26-primary --network "$NET" \
    -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 -e POSTGRES_PASSWORD="$(secret)" \
    -e CCE_TEST_REPLICATION_PASSWORD="$REPL_PASSWORD" -e CCE_TEST_LEGACY_PASSWORD="$(secret)" \
    -v "$REPO:/repo:ro" "$IMAGE" postgres -c logging_collector=on >/dev/null
wait_ready "$PRIMARY"
docker run -d --name "$STANDBY" --hostname db26-standby --network "$NET" \
    -e PGPASSWORD="$REPL_PASSWORD" -v "$REPO:/repo:ro" --entrypoint bash "$IMAGE" -c "
        set -e
        mkdir -p $DATA && chown postgres:postgres $DATA && chmod 0700 $DATA
        until gosu postgres pg_basebackup -h $PRIMARY -U replicator -D $DATA -R -X stream; do sleep 1; rm -rf $DATA/*; done
        exec gosu postgres postgres -D $DATA -c logging_collector=off" >/dev/null
wait_ready "$STANDBY"
expect 'standby는 복구 모드' "$(sql "$STANDBY" 'SELECT pg_is_in_recovery()')" t
expect 'primary logging_collector' "$(sql "$PRIMARY" 'SHOW logging_collector')" on
expect 'standby logging_collector' "$(sql "$STANDBY" 'SHOW logging_collector')" off

# 1. 기준값이 없으면 거부.
run_fix "$PRIMARY" "" --apply "$CONSENT"
expect '기준값 없음 종료 코드' "$RC" 2
expect '기준값 없음 reason_code' "$(field "$OUT" reason_code)" baseline_missing
expect '기준값 없음 후 log_statement' "$(sql "$PRIMARY" 'SHOW log_statement')" none

# 2. 미리보기: 변경 없음, 동의 필요 표시.
run_fix "$PRIMARY" "$AUDIT" --dry-run
expect '미리보기 종료 코드' "$RC" 0
expect '미리보기 outcome' "$(field "$OUT" outcome)" planned
expect '미리보기 consent_required' "$(field "$OUT" consent_required)" True
expect '미리보기 consent_flag' "$(field "$OUT" consent_flag)" "$CONSENT"
expect '미리보기 후 auto.conf 기록 없음' "$(auto_count "$PRIMARY" log_statement)" 0

# 3. 동의 없이 적용하면 거부.
run_fix "$PRIMARY" "$AUDIT" --apply
expect '동의 없음 종료 코드' "$RC" 2
expect '동의 없음 reason_code' "$(field "$OUT" reason_code)" consent_required
expect '동의 없음 consent_required' "$(field "$OUT" consent_required)" True
expect '동의 없음 changed' "$(field "$OUT" changed)" False
expect '동의 없음 후 log_statement' "$(sql "$PRIMARY" 'SHOW log_statement')" none
expect '동의 없음 후 log_connections' "$(sql "$PRIMARY" 'SHOW log_connections')" off

# 4. 동의하고 적용 → 점검 양호. standby에는 복제되지 않는다.
run_fix "$PRIMARY" "$AUDIT" --apply "$CONSENT"
expect 'primary 적용 종료 코드' "$RC" 0
expect 'primary 적용 outcome' "$(field "$OUT" outcome)" applied
expect 'primary 적용 후 점검' "$(field "$OUT" status)" pass
PRIMARY_BACKUP=$(field "$OUT" backup_id)
expect 'primary log_statement' "$(sql "$PRIMARY" 'SHOW log_statement')" ddl
expect 'primary log_connections(새 접속)' "$(sql "$PRIMARY" 'SHOW log_connections')" on
expect 'primary auto.conf에 log_statement' "$(auto_count "$PRIMARY" log_statement)" 1
expect 'standby로 복제되지 않음' "$(sql "$STANDBY" 'SHOW log_statement')" none
expect 'DCS 안내에 실제 patronictl 경로' "$(contains "$OUT" message /opt/albatross-patroni/bin/patronictl)" yes

# 5. 동의가 필요 없는 계획.
run_fix "$STANDBY" "$NO_CONSENT" --dry-run
expect '동의 불필요 consent_required' "$(field "$OUT" consent_required)" False
expect '동의 불필요 consent_flag' "$(field "$OUT" consent_flag)" None

# 6. standby: 재시작이 필요한 logging_collector는 바꾸지 않고, reload 가능한 설정만 적용.
run_fix "$STANDBY" "$WITH_RESTART" --apply "$CONSENT"
expect 'standby 적용 종료 코드' "$RC" 1
expect 'standby 적용 outcome' "$(field "$OUT" outcome)" incomplete
expect 'standby 적용 reason_code' "$(field "$OUT" reason_code)" manual_action_required
expect 'standby pending_restart 안내' "$(contains "$OUT" message 'pending_restart: logging_collector=on')" yes
STANDBY_BACKUP=$(field "$OUT" backup_id)
expect 'standby logging_collector 그대로' "$(sql "$STANDBY" 'SHOW logging_collector')" off
expect 'standby auto.conf에 logging_collector 없음' "$(auto_count "$STANDBY" logging_collector)" 0
expect 'standby log_statement 적용' "$(sql "$STANDBY" 'SHOW log_statement')" ddl
expect 'standby 적용 뒤 primary logging_collector 그대로' "$(sql "$PRIMARY" 'SHOW logging_collector')" on

# 7. 롤백.
run_fix "$PRIMARY" "$AUDIT" --rollback --backup-id "$PRIMARY_BACKUP"
expect 'primary 롤백 outcome' "$(field "$OUT" outcome)" rolled_back
expect 'primary 롤백 후 log_statement' "$(sql "$PRIMARY" 'SHOW log_statement')" none
expect 'primary 롤백 후 auto.conf 기록 없음' "$(auto_count "$PRIMARY" log_statement)" 0
run_fix "$STANDBY" "$WITH_RESTART" --rollback --backup-id "$STANDBY_BACKUP"
expect 'standby 롤백 outcome' "$(field "$OUT" outcome)" rolled_back
expect 'standby 롤백 후 log_statement' "$(sql "$STANDBY" 'SHOW log_statement')" none
expect 'standby 롤백 후 log_connections' "$(sql "$STANDBY" 'SHOW log_connections')" off

exit "$FAILED"
