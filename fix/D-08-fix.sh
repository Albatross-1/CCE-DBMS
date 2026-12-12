#!/usr/bin/env bash
# /fix/D-08-fix.sh
# D-08 안전한 암호화 알고리즘 사용 — 조치
#
# 이 노드의 password_encryption을 ALTER SYSTEM으로 scram-sha-256으로 바꾸고 reload한다.
# ALTER SYSTEM 값은 노드별 postgresql.auto.conf에만 저장되므로 primary와 standby 모두에서 실행한다.
# SCRAM이 아닌 저장 비밀번호는 바꾸지 않고 역할 이름과 재설정 방법만 안내한다(비밀번호를 다루지 않음).
# [실행] sudo bash fix/D-08-fix.sh [--dry-run | --apply | --rollback --backup-id ID]
CODE=D-08
TITLE='안전한 암호화 알고리즘 사용'
TARGET=scram-sha-256
# 설정은 바꿨지만 비밀번호 재설정이 남은 경우에도 설정 변경은 유지한다.
FIX_KEEP_PARTIAL=1
FIX_METADATA='{
  "mode": "auto",
  "description": "이 노드의 password_encryption을 ALTER SYSTEM으로 scram-sha-256으로 설정하고 reload합니다. Patroni 클러스터는 노드마다 실행하고, 영구 반영은 patronictl edit-config로 DCS postgresql.parameters에도 넣습니다.",
  "impact": "이후 설정·변경하는 비밀번호가 SCRAM-SHA-256으로 저장됩니다. 이미 저장된 비밀번호와 현재 접속은 바뀌지 않습니다. SCRAM이 아닌 비밀번호가 남아 있으면 역할별 재설정 전까지 점검은 취약으로 남고 결과는 incomplete입니다. 설정 롤백은 백업한 노드에서만 할 수 있습니다.",
  "consent_flag": null,
  "inputs": []
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
source "$FIX_DIR/fix_pg.sh" || exit 3

WEAK_SQL=$(cat <<'SQL'
SELECT rolname FROM pg_authid
WHERE rolpassword IS NOT NULL AND rolpassword NOT LIKE 'SCRAM-SHA-256$%'
ORDER BY rolname
SQL
)

fix_plan() {
    local weak=() names output
    pg_load_node || die 'PostgreSQL 노드 상태를 확인하지 못했습니다.'
    pg_read_setting password_encryption || die 'password_encryption을 읽지 못했습니다.'
    if [[ $PG_VALUE != "$TARGET" ]]; then
        CHANGES+=("password_encryption: $PG_VALUE -> $TARGET (이 노드 ALTER SYSTEM + reload)")
    else
        log "password_encryption이 이미 $TARGET입니다(postgresql.auto.conf: $PG_AUTO)."
    fi
    output=$(pgstate lines "$WEAK_SQL") || die 'SCRAM이 아닌 비밀번호 역할을 확인하지 못했습니다.'
    [[ -z $output ]] || mapfile -t weak <<< "$output"
    if (( ${#weak[@]} )); then
        names=$(IFS=,; printf '%s' "${weak[*]:0:20}")
        log "[수동] SCRAM이 아닌 저장 비밀번호 ${#weak[@]}개: $names"
        log "  password_encryption 적용 뒤, 앱 접속 정보를 바꿀 준비를 하고 역할마다 비밀번호를 다시 설정하세요."
        log "  psql의 \\password <역할>을 권장합니다. ALTER ROLE ... PASSWORD '평문'은 log_statement에 따라 로그에 남을 수 있습니다."
        log "  standby에서는 비밀번호를 바꿀 수 없습니다. primary에서 바꾸면 복제됩니다."
    fi
    pg_dcs_hint "password_encryption=$TARGET"
}

fix_apply() {
    pg_set_setting password_encryption "$TARGET"
}

fix_main "$@"
