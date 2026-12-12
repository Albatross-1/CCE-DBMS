#!/usr/bin/env bash
# D-02 조치 통합 테스트: PostgreSQL 16 primary + streaming standby(Patroni 없음)에서 실제 fix·check를 실행한다.
#
# 확인 항목
#   1. standby에서는 standby_skipped, 종료 코드 0, 변경 없음.
#   2. 동의(--accept-access-impact) 없이 --apply하면 거부(종료 코드 2).
#   3. 미리보기: 대상·보호 목록, consent_required=true. 접속 세션이 있는 역할(앱 계정 albatross_app, stale1)은
#      대상에서 빠지고 [수동] 안내가 나온다. 변경 없음.
#   4. --role로 대상 밖 역할(허용·보호·없는 역할)을 주면 거부(종료 코드 2).
#   5. 일괄 적용: 세션 없는 stale2만 잠그고 세션 있는 역할은 그대로, 결과 incomplete. 롤백.
#   6. --role로 세션 있는 stale1을 직접 지정한 적용: stale1만 NOLOGIN, 이미 연결된 세션은 유지, 결과 incomplete.
#      잠금은 standby로 복제된다. 백업 ID 롤백으로 LOGIN 복구.
#   7. 전체 적용(세션 있는 stale1은 --role로 지정) → applied, 점검 양호.
#   8. 역할을 지웠다 다시 만들어 OID가 바뀌면 롤백 거부(종료 코드 3), 아무것도 되돌리지 않음.
#
# 실행: bash tests/integration/run_d02_integration.sh   (docker 필요, postgres:16 이미지를 내려받음)
#       docker가 /usr/local/bin에 있는 관리 VM에서 sudo로 실행할 때:
#       sudo env "PATH=$PATH" bash tests/integration/run_d02_integration.sh
set -euo pipefail
HERE=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
IMAGE=cce-dbms-pg-fix-test
NET=cce-dbms-fix02-net
PRIMARY=cce-pg02-primary
STANDBY=cce-pg02-standby
DATA=/var/lib/postgresql/data
FAILED=0
CONSENT=--accept-access-impact
# check 예시처럼 앱 계정을 "app"으로 적은 기준값. 실제 앱 계정 albatross_app은 목록 밖이다.
PARTIAL='{"D-02":{"allowed_roles":["postgres","app","legacy_app"]}}'
FULL='{"D-02":{"allowed_roles":["postgres","app","legacy_app","replicator","admin2","albatross_app"]}}'

secret() { python3 -c 'import secrets; print(secrets.token_hex(16))'; }
REPL_PASSWORD=$(secret)

cleanup() {
    docker rm -f "$PRIMARY" "$STANDBY" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

sql() { docker exec "$1" runuser -u postgres -- psql -XqAt -h /var/run/postgresql -d postgres -c "$2"; }
login() { sql "$1" "SELECT rolcanlogin FROM pg_roles WHERE rolname = '$2'"; }
field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"; }
contains() {
    python3 -c 'import json,sys
try:
    value = json.loads(sys.argv[1])
    print("yes" if sys.argv[3] in str(value.get(sys.argv[2], "")) else "no")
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
    # run_fix 노드 기준값JSON 인자... → OUT, RC
    local node=$1 baseline=$2; shift 2
    RC=0
    OUT=$(docker exec -e "ALBATROSS_CCE_BASELINE=$baseline" "$node" bash /repo/fix/D-02-fix.sh "$@" 2>/dev/null) || RC=$?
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
wait_value() {
    # wait_value 노드 SQL 기대값: 복제·세션 반영을 기다린다.
    local i
    for i in $(seq 30); do
        [[ $(sql "$1" "$2") == "$3" ]] && return 0
        sleep 1
    done
    return 0
}

cleanup
docker build -q -t "$IMAGE" "$HERE" >/dev/null
docker network create "$NET" >/dev/null
docker run -d --name "$PRIMARY" --hostname db02-primary --network "$NET" \
    -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 -e POSTGRES_PASSWORD="$(secret)" \
    -e CCE_TEST_REPLICATION_PASSWORD="$REPL_PASSWORD" -e CCE_TEST_LEGACY_PASSWORD="$(secret)" \
    -v "$REPO:/repo:ro" "$IMAGE" >/dev/null
wait_ready "$PRIMARY"
sql "$PRIMARY" "CREATE ROLE app LOGIN; CREATE ROLE albatross_app LOGIN; CREATE ROLE stale1 LOGIN; CREATE ROLE stale2 LOGIN;
                CREATE ROLE admin2 LOGIN SUPERUSER; CREATE ROLE locked NOLOGIN" >/dev/null
docker run -d --name "$STANDBY" --hostname db02-standby --network "$NET" \
    -e PGPASSWORD="$REPL_PASSWORD" -v "$REPO:/repo:ro" --entrypoint bash "$IMAGE" -c "
        set -e
        mkdir -p $DATA && chown postgres:postgres $DATA && chmod 0700 $DATA
        until gosu postgres pg_basebackup -h $PRIMARY -U replicator -D $DATA -R -X stream; do sleep 1; rm -rf $DATA/*; done
        exec gosu postgres postgres -D $DATA" >/dev/null
wait_ready "$STANDBY"
expect 'standby는 복구 모드' "$(sql "$STANDBY" 'SELECT pg_is_in_recovery()')" t

# 1. standby는 건너뛴다.
run_fix "$STANDBY" "$PARTIAL" --apply "$CONSENT"
expect 'standby 종료 코드' "$RC" 0
expect 'standby outcome' "$(field "$OUT" outcome)" no_change
expect 'standby reason_code' "$(field "$OUT" reason_code)" standby_skipped
expect 'standby 실행 후 stale1 로그인 가능' "$(login "$PRIMARY" stale1)" t

# 2. 동의 없음.
run_fix "$PRIMARY" "$PARTIAL" --apply
expect '동의 없음 종료 코드' "$RC" 2
expect '동의 없음 reason_code' "$(field "$OUT" reason_code)" consent_required
expect '동의 없음 consent_required' "$(field "$OUT" consent_required)" True
expect '동의 없음 후 stale1' "$(login "$PRIMARY" stale1)" t

# 3. 미리보기: 앱 계정과 stale1의 세션을 하나씩 열어 둔다(로컬 소켓 trust, 테스트 컨테이너 전용).
for role in albatross_app stale1; do
    docker exec -d "$PRIMARY" runuser -u postgres -- psql -XqAt -h /var/run/postgresql -U "$role" -d postgres \
        -c "SELECT pg_sleep(600)"
    wait_value "$PRIMARY" "SELECT count(*) FROM pg_stat_activity WHERE usename = '$role'" 1
done
run_fix "$PRIMARY" "$PARTIAL" --dry-run
expect '미리보기 종료 코드' "$RC" 0
expect '미리보기 outcome' "$(field "$OUT" outcome)" planned
expect '미리보기 consent_required' "$(field "$OUT" consent_required)" True
expect '미리보기 대상 stale2' "$(contains "$OUT" plan 'stale2: LOGIN -> NOLOGIN')" yes
expect '미리보기 세션 있는 stale1은 대상 아님' "$(contains "$OUT" plan 'stale1')" no
expect '미리보기 세션 있는 앱 계정은 대상 아님' "$(contains "$OUT" plan 'albatross_app')" no
expect '미리보기 앱 계정 수동 안내' "$(contains "$OUT" message '[수동] albatross_app: 현재 접속 세션 1개. 사용 중인 계정이라 --role albatross_app 로 직접 지정해야 잠급니다.')" yes
expect '미리보기 stale1 수동 안내' "$(contains "$OUT" message '[수동] stale1: 현재 접속 세션 1개')" yes
expect '미리보기 보호 admin2' "$(contains "$OUT" message 'admin2(rolsuper)')" yes
expect '미리보기 보호 replicator' "$(contains "$OUT" message 'replicator(rolreplication)')" yes
expect '미리보기 보호 postgres' "$(contains "$OUT" message 'postgres(기본 관리 역할 postgres')" yes
expect '미리보기 후 stale1' "$(login "$PRIMARY" stale1)" t

# 4. 대상 밖 --role 거부.
for role in app admin2 postgres locked nobody; do
    run_fix "$PRIMARY" "$PARTIAL" --apply "$CONSENT" --role "$role"
    expect "--role $role 거부 종료 코드" "$RC" 2
    expect "--role $role 거부 reason_code" "$(field "$OUT" reason_code)" invalid_request
done
expect '거부 후 admin2' "$(login "$PRIMARY" admin2)" t

# 5. 일괄 적용: 세션 있는 역할은 빼고 잠근다.
run_fix "$PRIMARY" "$PARTIAL" --apply "$CONSENT"
expect '일괄 적용 종료 코드' "$RC" 1
expect '일괄 적용 outcome' "$(field "$OUT" outcome)" incomplete
expect '일괄 적용 reason_code' "$(field "$OUT" reason_code)" manual_action_required
BULK_BACKUP=$(field "$OUT" backup_id)
expect '일괄 적용 stale2 잠김' "$(login "$PRIMARY" stale2)" f
expect '일괄 적용 세션 있는 stale1 그대로' "$(login "$PRIMARY" stale1)" t
expect '일괄 적용 앱 계정 그대로' "$(login "$PRIMARY" albatross_app)" t
run_fix "$PRIMARY" "$PARTIAL" --rollback --backup-id "$BULK_BACKUP"
expect '일괄 적용 롤백 outcome' "$(field "$OUT" outcome)" rolled_back
expect '일괄 적용 롤백 후 stale2' "$(login "$PRIMARY" stale2)" t

# 6. --role로 세션 있는 stale1을 직접 지정한 적용.
run_fix "$PRIMARY" "$PARTIAL" --dry-run --role stale1
expect '지정 미리보기 stale1 대상과 세션 수' "$(contains "$OUT" plan 'stale1: LOGIN -> NOLOGIN (현재 접속 세션 1개는 유지)')" yes
expect '지정 미리보기 세션 유지 안내' "$(contains "$OUT" message '이미 연결된 세션은 끊기지 않습니다')" yes
run_fix "$PRIMARY" "$PARTIAL" --apply "$CONSENT" --role stale1
expect '좁힌 적용 종료 코드' "$RC" 1
expect '좁힌 적용 outcome' "$(field "$OUT" outcome)" incomplete
expect '좁힌 적용 reason_code' "$(field "$OUT" reason_code)" manual_action_required
PARTIAL_BACKUP=$(field "$OUT" backup_id)
expect 'stale1 잠김' "$(login "$PRIMARY" stale1)" f
expect 'stale2 그대로' "$(login "$PRIMARY" stale2)" t
expect 'admin2 그대로' "$(login "$PRIMARY" admin2)" t
expect '앱 계정 그대로' "$(login "$PRIMARY" albatross_app)" t
expect 'replicator 그대로' "$(login "$PRIMARY" replicator)" t
expect '이미 연결된 stale1 세션 유지' "$(sql "$PRIMARY" "SELECT count(*) FROM pg_stat_activity WHERE usename = 'stale1'")" 1
wait_value "$STANDBY" "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'stale1'" f
expect '잠금이 standby로 복제' "$(login "$STANDBY" stale1)" f

# 롤백.
run_fix "$PRIMARY" "$PARTIAL" --rollback --backup-id "$PARTIAL_BACKUP"
expect '롤백 종료 코드' "$RC" 0
expect '롤백 outcome' "$(field "$OUT" outcome)" rolled_back
expect '롤백 후 stale1' "$(login "$PRIMARY" stale1)" t

# 7. 전체 적용 → 양호(보호 역할·앱 계정을 허용 목록에 넣은 기준값, 세션 있는 stale1은 직접 지정).
run_fix "$PRIMARY" "$FULL" --apply "$CONSENT" --role stale1 --role stale2
expect '전체 적용 종료 코드' "$RC" 0
expect '전체 적용 outcome' "$(field "$OUT" outcome)" applied
expect '전체 적용 후 점검' "$(field "$OUT" status)" pass
FULL_BACKUP=$(field "$OUT" backup_id)
expect '전체 적용 후 stale1' "$(login "$PRIMARY" stale1)" f
expect '전체 적용 후 stale2' "$(login "$PRIMARY" stale2)" f

# 8. OID가 바뀐 역할은 롤백 거부.
sql "$PRIMARY" "DROP ROLE stale2; CREATE ROLE stale2 NOLOGIN" >/dev/null
run_fix "$PRIMARY" "$FULL" --rollback --backup-id "$FULL_BACKUP"
expect 'OID 변경 롤백 종료 코드' "$RC" 3
expect 'OID 변경 거부 사유' "$(contains "$OUT" message 'OID')" yes
expect 'OID 거부 후 stale1 그대로 잠김' "$(login "$PRIMARY" stale1)" f
expect 'OID 거부 후 새 stale2 그대로' "$(login "$PRIMARY" stale2)" f

exit "$FAILED"
