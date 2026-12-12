#!/usr/bin/env bash
# /fix/D-14-fix.sh
# D-14 주요 파일 접근 권한 — 조치
#
# check/D-14.sh와 같은 쿼리로 실행 중인 경로를 조회해 권한 비트만 줄인다(chmod). 소유자는 바꾸지 않는다.
#   설정 파일(config_file, hba_file, ident_file, pg_file_settings의 포함 파일)·로그 파일 0640 이하
#   ~postgres/.psql_history 0600 이하, data_directory 0700 이하
# 심볼릭 링크, 하드링크가 여러 개인 파일, data_directory 밖으로 나가는 설정·로그 경로,
# 소유자가 root·postgres가 아닌 파일은 건드리지 않고 수동 조치로 남긴다. patroni.yml은 대상이 아니다.
# 파일 권한은 노드마다 다르므로 primary와 standby 모두에서 실행한다.
# [실행] sudo bash fix/D-14-fix.sh [--dry-run | --apply | --rollback --backup-id ID]
CODE=D-14
TITLE='주요 파일 접근 권한 설정'
# 바꿀 수 있는 파일만 바꾸고, 수동 조치가 남아도 적용분은 유지한다.
FIX_KEEP_PARTIAL=1
FIX_METADATA='{
  "mode": "auto",
  "description": "check/D-14.sh와 같은 쿼리로 실행 중인 PostgreSQL의 설정 파일, 로그 파일, .psql_history, data_directory 경로를 조회해 권한 비트만 줄입니다(설정·로그 0640, .psql_history 0600, data_directory 0700). 소유자는 바꾸지 않고, 노드마다 실행합니다.",
  "impact": "PostgreSQL 운영체제 계정 외의 그룹·사용자가 설정 파일과 로그를 읽거나 쓰지 못하게 됩니다. 그룹 권한으로 파일을 읽던 백업·모니터링 도구가 있으면 접근이 끊길 수 있습니다. data_directory를 0750에서 0700으로 줄이면 그룹 읽기를 쓰던 백업 도구도 접근하지 못합니다. Patroni는 재시작할 때 postgresql.conf와 pg_hba.conf를 다시 만들어 권한이 바뀔 수 있으므로 재시작 뒤에 다시 점검하세요. 심볼릭 링크, 하드링크가 여러 개인 파일, data_directory 밖의 경로, 소유자가 root·postgres가 아닌 파일은 바꾸지 않고 결과를 incomplete로 남깁니다. 롤백은 백업한 노드에서 권한과 소유자 기록으로 되돌립니다.",
  "consent_flag": null,
  "inputs": []
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
source "$FIX_DIR/fix_pg.sh" || exit 3

FILES=()
OWNERS=()
MODES=()

fix_plan() {
    local output status kind path uid mode new reason manual=0
    pg_load_node || die 'PostgreSQL 노드 상태를 확인하지 못했습니다.'
    output=$(pgstate plan-files) || die '점검 대상 파일 경로를 조회하지 못했습니다.'
    while IFS=$'\t' read -r status kind path uid mode new reason; do
        [[ -n $status ]] || continue
        case $status in
            change)
                CHANGES+=("$path: 권한 $mode -> $new (UID $uid 유지)")
                FILES+=("$path"); OWNERS+=("$uid"); MODES+=("$new") ;;
            ok)
                log "$path: 권한 $mode 기준 충족" ;;
            missing)
                log "$path: $reason" ;;
            manual)
                manual=1
                log "[수동] $path: $reason (UID $uid, 권한 $mode)" ;;
            note)
                log "[주의] $reason" ;;
            *)
                die "알 수 없는 계획 상태입니다: $status" ;;
        esac
    done <<< "$output"
    if (( manual )); then
        log "  수동 조치 대상은 용도와 소유자를 확인한 뒤 운영자가 직접 정리하세요. 예: sudo chown postgres:postgres <파일>; sudo chmod 0640 <파일>"
    fi
    log "[주의] Patroni는 재시작할 때 postgresql.conf와 pg_hba.conf를 다시 만들어 권한이 바뀔 수 있습니다. 재시작 뒤에 다시 점검하세요."
}

fix_backup_init() { pg_logged begin "$BACKUP" "$CODE"; }

fix_apply() {
    local i
    # 먼저 모두 기록한 뒤 바꾼다. 중간에 실패하면 자동 복구가 기록으로 되돌린다.
    for i in "${!FILES[@]}"; do
        backup_file "${FILES[i]}" "mode-$i" mode
    done
    for i in "${!FILES[@]}"; do
        state metadata "$BACKUP" "$CODE" "${FILES[i]}" "${OWNERS[i]}" "${MODES[i]}" ||
            die "권한을 바꾸지 못했습니다: ${FILES[i]}"
        log "[적용] ${FILES[i]}: 권한 ${MODES[i]}"
    done
}

# 파일 기록만 쓰므로 설정 검증·복구 훅은 쓰지 않는다. 롤백 노드 확인만 한다.
fix_verify_applied() {
    local i current
    for i in "${!FILES[@]}"; do
        current=$(stat -c '%a' -- "${FILES[i]}") || return 1
        (( 8#$current == 8#${MODES[i]} )) || { log "[오류] ${FILES[i]} 권한이 $current입니다."; return 1; }
    done
}
fix_capture_after() { :; }
fix_restore() { :; }

fix_main "$@"
