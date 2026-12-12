# PostgreSQL helpers for fix/D-XX-fix.sh. Source after fix_common.sh.
# DB 상태 백업·검증·복구를 fix_common.sh의 훅에 연결한다.
PG_TOOL=$FIX_DIR/fix_pg.py
PG_ROLE=
PG_SYSTEM_ID=
PG_HOST=
# 안내 문구에만 쓴다. 읽지 않는다. albatross-mgmt ansible/deployment/deploy-patroni-bootstrap.yml이
# 설정을 /etc/albatross/db-ha/patroni.yml에, Patroni를 /opt/albatross-patroni venv에 설치한다.
PATRONI_CONFIG_HINT=/etc/albatross/db-ha/patroni.yml
PATRONICTL_HINT=/opt/albatross-patroni/bin/patronictl
# albatross-mgmt templates/telegraf.conf.j2는 PostgreSQL 로그를 journald(journalctl)에서 읽어 Loki로 보낸다.
PG_TELEGRAF_NOTE='[주의] logging_collector=on이면 PostgreSQL 로그가 journald 대신 log_directory 파일로 가서 Telegraf→Loki 수집이 끊깁니다. 켜기 전에 Telegraf 수집 경로(파일 tail)를 먼저 바꾸세요.'

pgstate() { python3 -I -B "$PG_TOOL" "$@"; }

# 노드 역할(primary/standby)과 클러스터 식별자를 읽는다.
pg_load_node() {
    local raw
    raw=$(pgstate node) || return 1
    IFS=$'\t' read -r PG_ROLE PG_SYSTEM_ID PG_HOST <<< "$raw"
    [[ $PG_ROLE == primary || $PG_ROLE == standby ]] || return 1
    log "노드: $PG_HOST ($PG_ROLE)"
}

# 계정·권한처럼 복제되는 변경은 primary에서만 한다. standby면 건너뛰도록 표시한다.
pg_primary_only() {
    pg_load_node || die 'PostgreSQL primary 여부를 확인하지 못했습니다.'
    if [[ $PG_ROLE != primary ]]; then
        FIX_SKIP_REASON=standby_skipped
        log '[건너뜀] standby 노드입니다. 이 변경은 primary에서 실행하면 복제됩니다.'
        return 1
    fi
}

# 설정 하나의 현재 상태를 PG_VALUE, PG_AUTO(없으면 -), PG_CONTEXT, PG_PENDING_RESTART로 읽는다.
pg_read_setting() {
    local raw
    raw=$(pgstate setting "$1") || return 1
    IFS=$'\t' read -r PG_VALUE PG_AUTO PG_CONTEXT PG_PENDING_RESTART <<< "$raw"
}

# 이 노드에 ALTER SYSTEM + reload를 적용하고 백업에 기록한다.
pg_set_setting() {
    pg_logged set "$BACKUP" "$CODE" "$1" "$2" || die "$1 설정을 적용하지 못했습니다."
    log "[적용] $1 = $2 (이 노드 postgresql.auto.conf, reload)"
}

# 안내 명령에 넣을 값을 사람이 읽고 복사하기 쉽게 인용한다. 끝 공백이 보이도록 작은따옴표를 쓴다.
pg_shell_quote() {
    if [[ $1 =~ ^[A-Za-z0-9_.,:=/@%+-]+$ ]]; then
        REPLY=$1
    else
        REPLY="'${1//\'/\'\\\'\'}'"
    fi
}

# ALTER SYSTEM은 복제되지 않는다. 클러스터 전체 영구 반영 방법을 안내한다.
pg_dcs_hint() {
    local pairs=() arg
    for arg in "$@"; do pg_shell_quote "$arg"; pairs+=(-p "$REPLY"); done
    log "[영구 반영] ALTER SYSTEM 값은 이 노드의 postgresql.auto.conf에만 저장됩니다. 모든 노드에서 이 스크립트를 실행하고,"
    log "  failover 뒤에도 유지되도록 운영자가 Patroni DCS의 postgresql.parameters에도 넣으세요. 예:"
    log "  sudo $PATRONICTL_HINT -c $PATRONI_CONFIG_HINT edit-config ${pairs[*]}"
    log "  (postgresql.auto.conf 값이 DCS 값보다 우선합니다. DCS 반영 뒤 auto.conf 값은 그대로 두거나 롤백으로 지웁니다.)"
}

# D-02·D-03 역할 계획을 PG_PLAN에 읽는다. 기준값 없음(2)·잘못된 --role(4)은 변경 없이 종료 코드 2.
PG_PLAN=
pg_role_plan() {
    local action=$1 rc=0
    shift
    PG_PLAN=$(pgstate "$action" -- "$@" 2>&1) || rc=$?
    case $rc in
        0) ;;
        2) REASON=baseline_missing; die "$PG_PLAN" ;;
        4) REASON=invalid_request; die "$PG_PLAN" ;;
        *) die "역할 계획을 만들지 못했습니다: $PG_PLAN" ;;
    esac
}

# 실패 사유를 결과 JSON의 message에도 남긴다.
pg_logged() {
    local output
    output=$(pgstate "$@" 2>&1) && return 0
    log "[오류] $output"
    return 3
}

# 재시작이 필요한 설정. 스크립트는 바꾸지도 재시작하지도 않는다.
pg_restart_hint() {
    local pairs=() arg
    for arg in "$@"; do pg_shell_quote "$arg"; pairs+=(-p "$REPLY"); done
    log "[재시작 필요] pending_restart: $* — reload로 적용되지 않아 바꾸지 않았습니다. 운영자가 DCS에 넣고 점검 창에 재시작합니다."
    log "  sudo $PATRONICTL_HINT -c $PATRONI_CONFIG_HINT edit-config ${pairs[*]}"
    log "  sudo $PATRONICTL_HINT -c $PATRONI_CONFIG_HINT restart <클러스터 이름> --pending"
    if [[ " $* " == *" logging_collector="* ]]; then log "  $PG_TELEGRAF_NOTE"; fi
}

fix_backup_init() { pg_logged begin "$BACKUP" "$CODE"; }
fix_verify_applied() { pg_logged verify "$BACKUP" "$CODE"; }
fix_capture_after() { pg_logged seal "$BACKUP" "$CODE"; }
fix_validate_restore() { pg_logged validate "$BACKUP" "$CODE"; }
fix_restore() { pg_logged restore "$BACKUP" "$CODE" || { RESTORE_INCOMPLETE=1; return 3; }; }
