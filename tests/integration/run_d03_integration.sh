#!/usr/bin/env bash
# D-03 조치 통합 테스트: PostgreSQL 16 primary + streaming standby(Patroni 없음)에서 실제 fix·check를 실행한다.
#
# 확인 항목
#   1. 기준값이 없거나 대상 역할을 명시하지 않으면 변경 없이 종료 코드 2.
#   2. standby에서는 standby_skipped, 종료 코드 0.
#   3. 동의 없이 --apply하면 거부. 없는 역할을 --role로 주면 거부.
#   4. 미리보기: 대상만 계획, 기간 안·이미 만료·보호 역할·비밀번호 없음은 바꾸지 않음, passwordcheck 안내.
#   5. 적용: 대상에만 VALID UNTIL(now + max_password_days). 복잡도 정책이 남아 incomplete, 적용분 유지. standby로 복제.
#   6. --role로 대상 추가 후 롤백하면 원래대로(만료일 없음 → infinity).
#   7. 역할을 지웠다 다시 만들어 OID가 바뀌면 롤백 거부(종료 코드 3).
#
# 실행: bash tests/integration/run_d03_integration.sh   (docker 필요, postgres:16 이미지를 내려받음)
#       docker가 /usr/local/bin에 있는 관리 VM에서 sudo로 실행할 때:
#       sudo env "PATH=$PATH" bash tests/integration/run_d03_integration.sh
set -euo pipefail
HERE=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
IMAGE=cce-dbms-pg-fix-test
NET=cce-dbms-fix03-net
PRIMARY=cce-pg03-primary
STANDBY=cce-pg03-standby
DATA=/var/lib/postgresql/data
FAILED=0
CONSENT=--accept-access-impact
POLICY='{"D-03":{"expiry_roles":["app_svc","svc_ok","svc_old","nopw","admin2","locked"],"max_password_days":90,"complexity":"passwordcheck"}}'
NO_ROLES='{"D-03":{"max_password_days":90,"complexity":"passwordcheck"}}'

secret() { python3 -c 'import secrets; print(secrets.token_hex(16))'; }
REPL_PASSWORD=$(secret)

cleanup() {
    docker rm -f "$PRIMARY" "$STANDBY" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

sql() { docker exec "$1" runuser -u postgres -- psql -XqAt -h /var/run/postgresql -d postgres -c "$2"; }
# 만료까지 남은 일수(만료일 없음·infinity는 none, 이미 지났으면 음수).
days() {
    sql "$1" "SELECT CASE WHEN rolvaliduntil IS NULL OR NOT isfinite(rolvaliduntil) THEN 'none'
              ELSE ceil(extract(epoch FROM rolvaliduntil - now()) / 86400)::text END
              FROM pg_authid WHERE rolname = '$2'"
}
# 만료 시각 원래 값(전후 비교용, 시간이 지나도 바뀌지 않음).
valid_until() { sql "$1" "SELECT COALESCE(rolvaliduntil::text, 'none') FROM pg_authid WHERE rolname = '$2'"; }
# between 값 최소 최대: 정수 범위 안이면 yes.
between() { [[ $1 =~ ^-?[0-9]+$ ]] && (( $2 <= $1 && $1 <= $3 )) && echo yes || echo no; }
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
    local node=$1 baseline=$2; shift 2
    local env=()
    [[ -z $baseline ]] || env=(-e "ALBATROSS_CCE_BASELINE=$baseline")
    RC=0
    OUT=$(docker exec ${env[@]+"${env[@]}"} "$node" bash /repo/fix/D-03-fix.sh "$@" 2>/dev/null) || RC=$?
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
docker run -d --name "$PRIMARY" --hostname db03-primary --network "$NET" \
    -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 -e POSTGRES_PASSWORD="$(secret)" \
    -e CCE_TEST_REPLICATION_PASSWORD="$REPL_PASSWORD" -e CCE_TEST_LEGACY_PASSWORD="$(secret)" \
    -v "$REPO:/repo:ro" "$IMAGE" >/dev/null
wait_ready "$PRIMARY"
# 비밀번호는 실행마다 임의로 만들어 표준 입력으로 넘긴다.
printf '%s\n' \
    "CREATE ROLE app_svc LOGIN PASSWORD :'pw';" \
    "CREATE ROLE svc_ok LOGIN PASSWORD :'pw' VALID UNTIL '$(date -u -d '+10 days' '+%Y-%m-%d %H:%M:%S')+00';" \
    "CREATE ROLE svc_old LOGIN PASSWORD :'pw' VALID UNTIL '$(date -u -d '-1 day' '+%Y-%m-%d %H:%M:%S')+00';" \
    "CREATE ROLE nopw LOGIN;" \
    "CREATE ROLE admin2 LOGIN SUPERUSER PASSWORD :'pw';" \
    "CREATE ROLE locked NOLOGIN PASSWORD :'pw';" |
    docker exec -i "$PRIMARY" runuser -u postgres -- psql -XqAt -v ON_ERROR_STOP=1 -h /var/run/postgresql \
        -d postgres -v pw="$(secret)" >/dev/null
docker run -d --name "$STANDBY" --hostname db03-standby --network "$NET" \
    -e PGPASSWORD="$REPL_PASSWORD" -v "$REPO:/repo:ro" --entrypoint bash "$IMAGE" -c "
        set -e
        mkdir -p $DATA && chown postgres:postgres $DATA && chmod 0700 $DATA
        until gosu postgres pg_basebackup -h $PRIMARY -U replicator -D $DATA -R -X stream; do sleep 1; rm -rf $DATA/*; done
        exec gosu postgres postgres -D $DATA" >/dev/null
wait_ready "$STANDBY"
SVC_OK_BEFORE=$(valid_until "$PRIMARY" svc_ok)
SVC_OLD_BEFORE=$(valid_until "$PRIMARY" svc_old)
expect 'svc_ok는 기간 안(1~90일)' "$(between "$(days "$PRIMARY" svc_ok)" 1 90)" yes
expect 'svc_old는 이미 만료' "$(between "$(days "$PRIMARY" svc_old)" -36500 0)" yes

# 1. 기준값 없음, 대상 명시 없음.
run_fix "$PRIMARY" "" --apply "$CONSENT"
expect '기준값 없음 종료 코드' "$RC" 2
expect '기준값 없음 reason_code' "$(field "$OUT" reason_code)" baseline_missing
run_fix "$PRIMARY" "$NO_ROLES" --apply "$CONSENT"
expect '대상 명시 없음 종료 코드' "$RC" 2
expect '대상 명시 없음 reason_code' "$(field "$OUT" reason_code)" baseline_missing
expect '거부 후 app_svc' "$(days "$PRIMARY" app_svc)" none

# 2. standby는 건너뛴다.
run_fix "$STANDBY" "$POLICY" --apply "$CONSENT"
expect 'standby 종료 코드' "$RC" 0
expect 'standby reason_code' "$(field "$OUT" reason_code)" standby_skipped

# 3. 동의 없음, 없는 역할.
run_fix "$PRIMARY" "$POLICY" --apply
expect '동의 없음 종료 코드' "$RC" 2
expect '동의 없음 reason_code' "$(field "$OUT" reason_code)" consent_required
run_fix "$PRIMARY" "$POLICY" --apply "$CONSENT" --role nobody
expect '없는 역할 종료 코드' "$RC" 2
expect '없는 역할 reason_code' "$(field "$OUT" reason_code)" invalid_request

# 4. 미리보기.
run_fix "$PRIMARY" "$POLICY" --dry-run
expect '미리보기 outcome' "$(field "$OUT" outcome)" planned
expect '미리보기 consent_required' "$(field "$OUT" consent_required)" True
expect '미리보기 대상은 app_svc 하나' "$(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1])["plan"]))' "$OUT")" 1
expect '미리보기 app_svc' "$(contains "$OUT" plan 'app_svc: VALID UNTIL 없음')" yes
expect '미리보기 이미 만료 안내' "$(contains "$OUT" message '[수동] svc_old')" yes
expect '미리보기 보호 역할 안내' "$(contains "$OUT" message '[수동] admin2: 보호 역할')" yes
expect '미리보기 passwordcheck 안내' "$(contains "$OUT" message 'passwordcheck')" yes
expect '미리보기 후 app_svc' "$(days "$PRIMARY" app_svc)" none

# 5. 적용.
run_fix "$PRIMARY" "$POLICY" --apply "$CONSENT"
expect '적용 종료 코드' "$RC" 1
expect '적용 outcome' "$(field "$OUT" outcome)" incomplete
expect '적용 reason_code' "$(field "$OUT" reason_code)" manual_action_required
FIRST_BACKUP=$(field "$OUT" backup_id)
expect 'app_svc 만료일 89~90일' "$(between "$(days "$PRIMARY" app_svc)" 89 90)" yes
APP_SVC_AFTER=$(valid_until "$PRIMARY" app_svc)
expect 'svc_ok 그대로' "$(valid_until "$PRIMARY" svc_ok)" "$SVC_OK_BEFORE"
expect 'svc_old 그대로 만료' "$(valid_until "$PRIMARY" svc_old)" "$SVC_OLD_BEFORE"
expect 'admin2 그대로' "$(days "$PRIMARY" admin2)" none
expect 'nopw 그대로' "$(days "$PRIMARY" nopw)" none
wait_value "$STANDBY" "SELECT rolvaliduntil IS NOT NULL FROM pg_authid WHERE rolname = 'app_svc'" t
expect '만료일이 standby로 복제' "$(valid_until "$STANDBY" app_svc)" "$APP_SVC_AFTER"

# 6. --role로 추가하고 롤백.
run_fix "$PRIMARY" "$POLICY" --apply "$CONSENT" --role legacy_app
expect '--role 추가 적용 outcome' "$(field "$OUT" outcome)" incomplete
ADDED_BACKUP=$(field "$OUT" backup_id)
expect 'legacy_app 만료일 89~90일' "$(between "$(days "$PRIMARY" legacy_app)" 89 90)" yes
run_fix "$PRIMARY" "$POLICY" --rollback --backup-id "$ADDED_BACKUP"
expect '--role 추가 롤백 outcome' "$(field "$OUT" outcome)" rolled_back
expect '롤백 후 legacy_app 만료 없음' "$(days "$PRIMARY" legacy_app)" none
expect '다른 백업의 app_svc는 그대로' "$(valid_until "$PRIMARY" app_svc)" "$APP_SVC_AFTER"
run_fix "$PRIMARY" "$POLICY" --rollback --backup-id "$FIRST_BACKUP"
expect '첫 적용 롤백 outcome' "$(field "$OUT" outcome)" rolled_back
expect '롤백 후 app_svc 만료 없음' "$(days "$PRIMARY" app_svc)" none

# 7. OID가 바뀐 역할은 롤백 거부.
run_fix "$PRIMARY" "$POLICY" --apply "$CONSENT"
OID_BACKUP=$(field "$OUT" backup_id)
printf '%s\n' "DROP ROLE app_svc;" "CREATE ROLE app_svc LOGIN PASSWORD :'pw';" |
    docker exec -i "$PRIMARY" runuser -u postgres -- psql -XqAt -v ON_ERROR_STOP=1 -h /var/run/postgresql \
        -d postgres -v pw="$(secret)" >/dev/null
run_fix "$PRIMARY" "$POLICY" --rollback --backup-id "$OID_BACKUP"
expect 'OID 변경 롤백 종료 코드' "$RC" 3
expect 'OID 변경 거부 사유' "$(contains "$OUT" message 'OID')" yes
expect 'OID 거부 후 새 app_svc 그대로' "$(days "$PRIMARY" app_svc)" none

exit "$FAILED"
