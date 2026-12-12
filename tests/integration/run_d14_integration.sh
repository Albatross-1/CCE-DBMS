#!/usr/bin/env bash
# D-14 조치 통합 테스트: PostgreSQL 16 컨테이너 하나에서 실제 fix·check를 실행한다(Patroni 없음).
#
# 확인 항목
#   1. --dry-run은 파일 권한·소유자를 바꾸지 않는다.
#   2. --apply는 권한 비트만 줄인다(설정·로그 0640, .psql_history 0600, data_directory 0700). 소유자는 그대로다.
#   3. 소유자가 root·postgres가 아닌 파일, 심볼릭 링크, 하드링크가 여러 개인 파일은 건드리지 않고 incomplete.
#   4. 백업 ID로 롤백하면 계속 기록되는 로그 파일까지 원래 권한으로 돌아간다.
#   5. 수동 조치 대상을 정리하면 applied, 점검 양호.
#
# 실행: bash tests/integration/run_d14_integration.sh   (docker 필요, postgres:16 이미지를 내려받음)
#       docker가 /usr/local/bin에 있는 관리 VM에서 sudo로 실행할 때:
#       sudo env "PATH=$PATH" bash tests/integration/run_d14_integration.sh
set -euo pipefail
HERE=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
IMAGE=cce-dbms-pg-fix-test
NODE=cce-pg14
DATA=/var/lib/postgresql/data
HISTORY=/var/lib/postgresql/.psql_history
FAILED=0

secret() { python3 -c 'import secrets; print(secrets.token_hex(16))'; }
cleanup() { docker rm -f "$NODE" >/dev/null 2>&1 || true; }
trap cleanup EXIT

in_node() { docker exec "$NODE" bash -c "$1"; }
sql() { docker exec "$NODE" runuser -u postgres -- psql -XqAt -h /var/run/postgresql -d postgres -c "$1"; }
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
    RC=0
    OUT=$(docker exec "$NODE" bash /repo/fix/D-14-fix.sh "$@" 2>/dev/null) || RC=$?
}
perm() { in_node "stat -c '%a %U' -- '$1'"; }
wait_ready() {
    local i
    for i in $(seq 60); do
        if docker exec "$NODE" runuser -u postgres -- pg_isready -q -h /var/run/postgresql; then return 0; fi
        sleep 1
    done
    echo "$NODE가 준비되지 않았습니다." >&2
    exit 3
}

cleanup
docker build -q -t "$IMAGE" "$HERE" >/dev/null
docker run -d --name "$NODE" --hostname db14 \
    -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 -e POSTGRES_PASSWORD="$(secret)" \
    -e CCE_TEST_REPLICATION_PASSWORD="$(secret)" -e CCE_TEST_LEGACY_PASSWORD="$(secret)" \
    -v "$REPO:/repo:ro" "$IMAGE" postgres -c logging_collector=on >/dev/null
wait_ready
expect '설정 파일이 data_directory 안' "$(sql 'SHOW config_file')" "$DATA/postgresql.conf"

# 취약 상태 만들기(테스트 컨테이너 안에서만).
in_node "
    set -e
    useradd -M -s /usr/sbin/nologin cceother
    printf 'log_min_messages = warning\n' > /tmp/cce_real.conf
    ln -s /tmp/cce_real.conf $DATA/cce_link.conf
    printf 'log_min_error_statement = error\n' > $DATA/cce_hard.conf
    ln $DATA/cce_hard.conf $DATA/cce_hard_twin.conf
    chown postgres:postgres $DATA/cce_hard.conf
    printf \"include 'cce_link.conf'\ninclude 'cce_hard.conf'\n\" >> $DATA/postgresql.conf
    chmod 0644 $DATA/postgresql.conf $DATA/cce_hard.conf /tmp/cce_real.conf
    chmod 0664 $DATA/pg_hba.conf
    chown cceother $DATA/pg_ident.conf && chmod 0644 $DATA/pg_ident.conf
    chmod 0750 $DATA
    printf 'SELECT 1;\n' > $HISTORY && chown postgres:postgres $HISTORY && chmod 0644 $HISTORY
"
LOG=$(in_node "ls -1t $DATA/log/* | head -n 1")
in_node "chmod 0644 '$LOG'"
expect '포함 파일이 pg_file_settings에 보임' \
    "$(sql "SELECT count(DISTINCT sourcefile) FROM pg_file_settings WHERE sourcefile LIKE '%cce_%'")" 2

snapshot() {
    in_node "stat -c '%n %a %U' -- $DATA $DATA/postgresql.conf $DATA/pg_hba.conf $DATA/pg_ident.conf \
        $DATA/cce_hard.conf /tmp/cce_real.conf '$LOG' $HISTORY"
}
BEFORE=$(snapshot)

# 1. 미리보기는 바꾸지 않는다.
run_fix --dry-run
expect '미리보기 종료 코드' "$RC" 0
expect '미리보기 outcome' "$(field "$OUT" outcome)" planned
expect '미리보기 consent_required' "$(field "$OUT" consent_required)" False
expect '미리보기 후 권한·소유자 그대로' "$(snapshot)" "$BEFORE"

# 2·3. 적용: 줄일 수 있는 것만 줄이고 나머지는 수동 조치.
run_fix --apply
expect '적용 종료 코드(수동 조치 남음)' "$RC" 1
expect '적용 outcome' "$(field "$OUT" outcome)" incomplete
expect '적용 reason_code' "$(field "$OUT" reason_code)" manual_action_required
BACKUP_ID=$(field "$OUT" backup_id)
expect 'data_directory' "$(perm "$DATA")" '700 postgres'
expect 'postgresql.conf' "$(perm "$DATA/postgresql.conf")" '640 postgres'
expect 'pg_hba.conf' "$(perm "$DATA/pg_hba.conf")" '640 postgres'
expect '로그 파일' "$(perm "$LOG")" '640 postgres'
expect '.psql_history' "$(perm "$HISTORY")" '600 postgres'
expect '소유자가 다른 pg_ident.conf는 그대로' "$(perm "$DATA/pg_ident.conf")" '644 cceother'
expect '심볼릭 링크 대상은 그대로' "$(perm /tmp/cce_real.conf)" '644 root'
expect '하드링크 파일은 그대로' "$(perm "$DATA/cce_hard.conf")" '644 postgres'
expect '소유자 사유 안내' "$(contains "$OUT" message '소유자 UID')" yes
expect '심볼릭 링크 사유 안내' "$(contains "$OUT" message '심볼릭 링크')" yes
expect '하드링크 사유 안내' "$(contains "$OUT" message '하드링크가 2개')" yes
expect 'Patroni 재시작 주의' "$(contains "$OUT" message 'Patroni는 재시작할 때')" yes

# 4. 롤백: 로그가 더 기록된 뒤에도 원래 권한으로 돌아간다.
sql "SELECT pg_catalog.pg_reload_conf()" >/dev/null
sql "DO \$\$BEGIN RAISE WARNING 'cce d14 log line'; END\$\$" >/dev/null 2>&1 || true
run_fix --rollback --backup-id "$BACKUP_ID"
expect '롤백 종료 코드' "$RC" 0
expect '롤백 outcome' "$(field "$OUT" outcome)" rolled_back
expect '롤백 후 권한·소유자 원래대로' "$(snapshot)" "$BEFORE"

# 5. 수동 조치 대상을 정리하면 양호.
in_node "
    set -e
    chown postgres:postgres $DATA/pg_ident.conf
    sed -i '/^include .cce_/d' $DATA/postgresql.conf
    rm -f $DATA/cce_link.conf $DATA/cce_hard_twin.conf $DATA/cce_hard.conf
"
run_fix --apply
expect '정리 후 적용 종료 코드' "$RC" 0
expect '정리 후 적용 outcome' "$(field "$OUT" outcome)" applied
expect '정리 후 점검' "$(field "$OUT" status)" pass
expect '정리 후 pg_ident.conf' "$(perm "$DATA/pg_ident.conf")" '640 postgres'

exit "$FAILED"
