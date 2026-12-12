#!/usr/bin/env bash
# D-08 조치 통합 테스트: PostgreSQL 16 primary + streaming standby(Patroni 없음)를 docker로 띄워 실제 fix·check를 실행한다.
#
# 확인 항목
#   1. --dry-run은 아무것도 바꾸지 않는다.
#   2. standby에서 ALTER SYSTEM + reload가 실제로 적용되고, 그 값은 primary로 복제되지 않는다.
#   3. SCRAM이 아닌 비밀번호가 남으면 설정은 유지하고 outcome=incomplete, reason_code=manual_action_required, 종료 코드 1.
#   4. 백업 manifest를 다른 노드로 옮겨 설정 롤백을 시도하면 거부한다(종료 코드 3).
#   5. 비밀번호를 SCRAM으로 재설정하면 applied, 점검 양호. 백업 ID로 롤백하면 원래 값으로 돌아간다.
#
# 실행: bash tests/integration/run_d08_integration.sh   (docker 필요, postgres:16 이미지를 내려받음)
# 비밀번호는 실행할 때마다 임의로 만들고 컨테이너와 함께 지운다.
set -euo pipefail
HERE=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
IMAGE=cce-dbms-pg-fix-test
NET=cce-dbms-fix-net
PRIMARY=cce-pg-primary
STANDBY=cce-pg-standby
DATA=/var/lib/postgresql/data
FAILED=0

secret() { python3 -c 'import secrets; print(secrets.token_hex(16))'; }
REPL_PASSWORD=$(secret)
LEGACY_PASSWORD=$(secret)
NEW_PASSWORD=$(secret)

cleanup() {
    docker rm -f "$PRIMARY" "$STANDBY" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

sql() { docker exec "$1" runuser -u postgres -- psql -XqAt -h /var/run/postgresql -d postgres -c "$2"; }
fix() { local node=$1; shift; docker exec "$node" bash /repo/fix/D-08-fix.sh "$@"; }
field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"; }
# JSON 필드에 문구가 들어 있으면 yes. JSON이 아니면 no.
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
    # 결과 JSON을 OUT, 종료 코드를 RC에 담는다.
    local node=$1; shift
    RC=0
    OUT=$(fix "$node" "$@" 2>/dev/null) || RC=$?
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
docker run -d --name "$PRIMARY" --hostname db-primary --network "$NET" \
    -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 -e POSTGRES_PASSWORD="$(secret)" \
    -e CCE_TEST_REPLICATION_PASSWORD="$REPL_PASSWORD" -e CCE_TEST_LEGACY_PASSWORD="$LEGACY_PASSWORD" \
    -v "$REPO:/repo:ro" "$IMAGE" >/dev/null
wait_ready "$PRIMARY"
docker run -d --name "$STANDBY" --hostname db-standby --network "$NET" \
    -e PGPASSWORD="$REPL_PASSWORD" -v "$REPO:/repo:ro" --entrypoint bash "$IMAGE" -c "
        set -e
        mkdir -p $DATA && chown postgres:postgres $DATA && chmod 0700 $DATA
        until gosu postgres pg_basebackup -h $PRIMARY -U replicator -D $DATA -R -X stream; do sleep 1; rm -rf $DATA/*; done
        exec gosu postgres postgres -D $DATA" >/dev/null
wait_ready "$STANDBY"
expect 'standby는 복구 모드' "$(sql "$STANDBY" 'SELECT pg_is_in_recovery()')" t

# 1. 미리보기는 변경하지 않는다.
run_fix "$PRIMARY" --dry-run
expect 'primary 미리보기 종료 코드' "$RC" 0
expect 'primary 미리보기 outcome' "$(field "$OUT" outcome)" planned
expect '미리보기 후 primary 값' "$(sql "$PRIMARY" 'SHOW password_encryption')" md5
expect '미리보기 후 auto.conf 기록 없음' \
    "$(sql "$PRIMARY" "SELECT count(*) FROM pg_file_settings WHERE name = 'password_encryption' AND sourcefile LIKE '%postgresql.auto.conf'")" 0

# 2·3. standby에서 ALTER SYSTEM + reload. md5 비밀번호(legacy_app)가 남아 incomplete.
run_fix "$STANDBY" --apply
expect 'standby 적용 종료 코드' "$RC" 1
expect 'standby 적용 outcome' "$(field "$OUT" outcome)" incomplete
expect 'standby 적용 reason_code' "$(field "$OUT" reason_code)" manual_action_required
STANDBY_BACKUP=$(field "$OUT" backup_id)
expect 'standby 적용 후 값' "$(sql "$STANDBY" 'SHOW password_encryption')" scram-sha-256
expect 'standby auto.conf에 기록' \
    "$(sql "$STANDBY" "SELECT setting FROM pg_file_settings WHERE name = 'password_encryption' AND sourcefile LIKE '%postgresql.auto.conf'")" scram-sha-256
expect 'ALTER SYSTEM은 primary로 복제되지 않음' "$(sql "$PRIMARY" 'SHOW password_encryption')" md5

# 4. standby 백업을 primary로 옮겨 롤백하면 거부한다.
#    docker cp 파이프는 0B를 복사하고도 성공할 수 있어, README의 failover 절차와 같은 tar 파이프로 옮긴다.
docker exec "$PRIMARY" install -d -m 0700 -o root -g root /var/backups/kisa /var/backups/kisa/D-08
docker exec "$STANDBY" tar -C /var/backups/kisa -cf - "D-08/$STANDBY_BACKUP" |
    docker exec -i "$PRIMARY" tar -C /var/backups/kisa -xpf - || true
docker exec "$PRIMARY" chown -R root:root "/var/backups/kisa/D-08/$STANDBY_BACKUP" || true
expect 'primary로 옮긴 manifest.json 존재' \
    "$(docker exec "$PRIMARY" bash -c "test -f /var/backups/kisa/D-08/$STANDBY_BACKUP/manifest.json && echo yes || echo no")" yes
run_fix "$PRIMARY" --rollback --backup-id "$STANDBY_BACKUP"
expect '다른 노드에서 설정 롤백 거부 종료 코드' "$RC" 3
expect '거부 사유가 노드 불일치' "$(contains "$OUT" message '백업한 노드')" yes
expect '거부 후 primary 값 유지' "$(sql "$PRIMARY" 'SHOW password_encryption')" md5

# 5. primary 적용 → 비밀번호 재설정 → 재적용 없이 점검 양호 확인 → 롤백.
run_fix "$PRIMARY" --apply
expect 'primary 적용 outcome(md5 비밀번호 남음)' "$(field "$OUT" outcome)" incomplete
PRIMARY_BACKUP=$(field "$OUT" backup_id)
# psql 변수는 -c에서 치환되지 않으므로 표준 입력으로 보낸다.
printf '%s\n' "SET log_statement = 'none';" "ALTER ROLE legacy_app PASSWORD :'pw';" |
    docker exec -i "$PRIMARY" runuser -u postgres -- psql -XqAt -v ON_ERROR_STOP=1 -h /var/run/postgresql \
        -d postgres -v pw="$NEW_PASSWORD" >/dev/null
CHECK_RC=0
docker exec "$PRIMARY" bash /repo/check/D-08.sh >/dev/null || CHECK_RC=$?
expect '비밀번호 재설정 후 primary 점검' "$CHECK_RC" 0
run_fix "$PRIMARY" --apply
expect '재실행은 변경 없음' "$(field "$OUT" outcome)" no_change
run_fix "$PRIMARY" --rollback --backup-id "$PRIMARY_BACKUP"
expect 'primary 롤백 outcome' "$(field "$OUT" outcome)" rolled_back
expect 'primary 롤백 후 값' "$(sql "$PRIMARY" 'SHOW password_encryption')" md5
run_fix "$STANDBY" --rollback --backup-id "$STANDBY_BACKUP"
expect 'standby 롤백 outcome' "$(field "$OUT" outcome)" rolled_back
expect 'standby 롤백 후 auto.conf 기록 없음' \
    "$(sql "$STANDBY" "SELECT count(*) FROM pg_file_settings WHERE name = 'password_encryption' AND sourcefile LIKE '%postgresql.auto.conf'")" 0

exit "$FAILED"
