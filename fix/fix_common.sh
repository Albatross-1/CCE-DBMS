# Shared contract for fix/D-XX-fix.sh. Control scripts provide fix_plan and fix_apply.
# CCE-UNIX fix/fix_common.sh(contract_version 2)에서 PostgreSQL 항목에 필요한 부분만 옮겼다.
# 출력 JSON, 종료 코드(0 완료, 1 재점검 미충족, 2 거부, 3 오류), 백업 ID 형식은 CCE-UNIX와 같다.
#
# 항목 스크립트가 지정할 수 있는 변수
#   CODE, TITLE, FIX_METADATA      필수
#   FIX_GUIDE_ONLY=1               수동 안내 항목. --describe 외 실행은 종료 코드 2
#   FIX_REQUIRES_CONSENT=1         --apply에 항상 --accept-access-impact 필요
#   FIX_KEEP_PARTIAL=1             재점검이 미충족이어도, 계획한 변경이 그대로 적용돼 있으면 유지한다
# 항목 스크립트가 정의할 수 있는 함수
#   fix_plan, fix_apply            필수
#   fix_option                     항목 전용 옵션. OPTION_USED에 소비한 인자 수를 넣는다
#   fix_backup_init                백업 디렉터리를 만든 직후 호출
#   fix_verify_applied             계획한 변경이 현재 적용돼 있으면 0
#   fix_validate_restore           명시적 롤백 전 검증
#   fix_restore MODE               파일 외 상태 복구(MODE=automatic|explicit)
#   fix_capture_after              봉인 직전 적용 후 상태 기록
# 시스템 경로를 먼저 쓴다. /usr/local은 콘솔 API 컨테이너(python:3.12)처럼 python3가 거기에만 있을 때
# --describe가 동작하도록 맨 뒤에 둔다.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
FIX_DIR=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || exit 3
CHECK_DIR=$FIX_DIR/../check

set -euo pipefail
STATE=$FIX_DIR/fix_state.py
FIX_SCOPE=PostgreSQL
CONSENT_FLAG=--accept-access-impact
OPERATION=dry-run
OUTCOME=rejected
REASON=invalid_request
ROLLBACK=not_requested
RESTORE_INCOMPLETE=0
EXIT_STATUS=2
CHANGED=false
DRY=1
APPLIED=0
NOT_RELOADED=0
CONSENT=0
# 이번 실행의 계획에 동의가 필요한지. 결과 JSON의 consent_required/consent_flag로 내보낸다.
CONSENT_REQUIRED=false
if [[ ${FIX_REQUIRES_CONSENT:-0} == 1 ]]; then CONSENT_REQUIRED=true; fi
BACKUP_ID=
BACKUP=
BEFORE_CHECK=
AFTER_CHECK=
FIX_SKIP_REASON=
MESSAGES=()
CHANGES=()
FIX_CHECK_ARGS=()
SAVED=()
TEMPS=()

log() { MESSAGES+=("$*"); }
die() { log "[중단] $*"; exit "$EXIT_STATUS"; }
say() { printf '%s\n' "$*" >&2; }
make_temp() { REPLY=$(mktemp "$@") || die '임시 파일 생성 실패'; TEMPS+=("$REPLY"); }

state() { python3 -I -B "$STATE" "$@"; }
backup_file() {
    local file=$1 name=${2:-${#SAVED[@]}_${1##*/}}
    state backup "$BACKUP" "$CODE" "$file" "$name" "${3:-file}" || die "백업 실패: $file"
    SAVED+=("$file")
}

# 계획 중 조건부로 동의가 필요해진 경우 호출한다. 미리보기에서는 계획에 표시만 한다.
require_consent() {
    CONSENT_REQUIRED=true
    if [[ $OPERATION == apply ]] && (( ! CONSENT )); then
        EXIT_STATUS=2 OUTCOME=rejected REASON=consent_required
        die "$1 $CONSENT_FLAG 동의가 필요합니다."
    fi
    log "[동의 필요] $1 적용 시 $CONSENT_FLAG를 지정합니다."
}

run_check() {
    local raw rc=0
    raw=$(timeout 60 bash "$CHECK_DIR/${CHECK_SCRIPT:-$CODE.sh}" "${FIX_CHECK_ARGS[@]}") || rc=$?
    CHECK_OUT=$(printf '%s' "$raw" | state check "$CODE" "$rc") || return 3
    CHECK_STATUS=$(printf '%s' "$CHECK_OUT" | state status) || return 3
    CHECK_RC=$rc
}

restore() {
    local kind=$1
    if [[ $kind == explicit ]] && declare -F fix_validate_restore >/dev/null; then fix_validate_restore || return 3; fi
    if [[ $kind == explicit ]]; then state validate "$BACKUP" "$CODE" || return 3; fi
    state restore "$BACKUP" "$CODE" validated || return 3
    if declare -F fix_restore >/dev/null; then fix_restore "$kind" || return 3; fi
    state restored "$BACKUP" "$CODE" || return 3
    log '[복구] 원래 설정으로 되돌렸습니다.'
}

report() {
    local rc=$? summary
    trap - EXIT
    set +e
    if (( rc && APPLIED )) && [[ $OPERATION == apply ]]; then
        if restore automatic; then
            ROLLBACK=restored
            CHANGED=false
            OUTCOME=rolled_back
        else
            rc=3
            CHANGED=true
            ROLLBACK=failed
            OUTCOME=error
            if (( RESTORE_INCOMPLETE )); then OUTCOME=rollback_incomplete; fi
            REASON=restore_failed
        fi
    fi
    local file
    for file in "${TEMPS[@]}"; do rm -f -- "$file"; done
    summary=$(IFS=$'\n'; printf '%s' "${MESSAGES[*]}")
    printf '%s\0' "$BEFORE_CHECK" "$AFTER_CHECK" "$summary" "${CHANGES[@]}" |
        state report "$CODE" "$TITLE" "$OPERATION" "$OUTCOME" "$REASON" "$BACKUP_ID" "$CHANGED" "$ROLLBACK" "$FIX_SCOPE" \
            "$CONSENT_REQUIRED" "$CONSENT_FLAG" \
        >&"$REPORT_FD" || rc=3
    exit "$rc"
}

seal_backup() {
    REASON=backup_seal_failed
    if declare -F fix_capture_after >/dev/null; then fix_capture_after || die '적용 후 상태를 기록하지 못했습니다.'; fi
    state seal "$BACKUP" "$CODE" || die '백업을 봉인하지 못했습니다.'
}

fix_main() {
    if [[ $# == 1 && $1 == --describe ]]; then
        state describe "$CODE" "$TITLE" "${0##*/}" "$FIX_METADATA"
        return
    fi

    local requested= backup_root=${BACKUP_ROOT:-/var/backups/kisa}
    exec {REPORT_FD}>&1
    trap report EXIT
    while (( $# )); do
        case $1 in
            --describe)
                die '설명 옵션은 단독으로 실행하세요.' ;;
            --contract-version)
                (( $# == 1 )) && [[ -z $requested ]] || die '계약 버전 옵션은 단독으로 실행하세요.'
                trap - EXIT
                printf '2\n'
                return ;;
            --dry-run|--apply|--rollback)
                [[ -z $requested ]] || die '실행 모드는 하나만 지정하세요.'
                requested=${1#--}; shift ;;
            --backup-id)
                [[ $# -ge 2 && -z $BACKUP_ID ]] || die '백업 ID를 하나 지정하세요.'
                BACKUP_ID=$2; shift 2 ;;
            --backup-root)
                [[ $# -ge 2 ]] || die '백업 경로를 지정하세요.'
                backup_root=$2; shift 2 ;;
            "$CONSENT_FLAG") CONSENT=1; shift ;;
            *)
                declare -F fix_option >/dev/null || die "알 수 없는 옵션: $1"
                OPTION_USED=1
                fix_option "$@"
                shift "$OPTION_USED" ;;
        esac
    done
    OPERATION=${requested:-dry-run}
    if [[ ${FIX_GUIDE_ONLY:-0} == 1 ]]; then
        REASON=manual_action_required
        die '수동 조치 항목입니다. --describe로 조치 및 복구 명령을 확인하세요.'
    fi
    (( EUID == 0 )) || die 'sudo로 실행하세요.'
    [[ $(uname -s) == Linux ]] || die 'Linux 전용 스크립트입니다.'
    [[ $backup_root == /* && $backup_root != / ]] || die '절대 백업 경로를 지정하세요.'
    if [[ $OPERATION == rollback ]]; then
        [[ $BACKUP_ID =~ ^[0-9]{8}T[0-9]{6}Z\.[a-zA-Z0-9]{8}$ ]] || die '유효한 --backup-id가 필요합니다.'
    else
        [[ -z $BACKUP_ID ]] || die '--backup-id는 롤백에만 사용합니다.'
    fi
    if [[ $OPERATION == apply && ${FIX_REQUIRES_CONSENT:-0} == 1 ]] && (( ! CONSENT )); then
        REASON=consent_required
        die "$CONSENT_FLAG 동의가 필요합니다."
    fi

    if [[ $OPERATION != dry-run ]]; then
        DRY=0
        exec {mutation_lock}>/run/lock/cce-fix.lock
        flock -n "$mutation_lock" || die '다른 조치가 진행 중입니다.'
    fi
    if [[ $OPERATION == rollback ]]; then
        BACKUP="$backup_root/$CODE/$BACKUP_ID"
        [[ -f $BACKUP/manifest.json ]] || die '해당 항목의 백업이 없습니다.'
        EXIT_STATUS=3 OUTCOME=error REASON=restore_failed ROLLBACK=failed
        run_check && BEFORE_CHECK=$CHECK_OUT
        if ! restore explicit; then
            if (( RESTORE_INCOMPLETE )); then OUTCOME=rollback_incomplete; fi
            die '지정한 백업을 복구하지 못했습니다.'
        fi
        CHANGED=true ROLLBACK=restored
        run_check || die '복구 후 점검 결과를 읽지 못했습니다.'
        AFTER_CHECK=$CHECK_OUT OUTCOME=rolled_back REASON=rollback_completed
        return 0
    fi
    fix_plan >&2
    EXIT_STATUS=3 OUTCOME=error REASON=check_error
    run_check || die '점검 JSON과 종료 코드를 확인하세요.'
    BEFORE_CHECK=$CHECK_OUT
    if [[ -n $FIX_SKIP_REASON ]]; then
        # standby 등 이 노드에서 할 일이 없는 경우. 콘솔은 after 점검 결과로 판정한다.
        OUTCOME=no_change REASON=$FIX_SKIP_REASON
        return 0
    fi
    if [[ $OPERATION == dry-run ]]; then
        OUTCOME=planned REASON=dry_run
        return 0
    fi
    if (( ! ${#CHANGES[@]} )); then
        OUTCOME=no_change REASON=no_change_needed
        if (( CHECK_RC )); then OUTCOME=incomplete REASON=manual_action_required; return 1; fi
        return 0
    fi

    OUTCOME=error REASON=apply_failed
    (umask 077; mkdir -p -- "$backup_root/$CODE") || die '백업 디렉터리를 만들지 못했습니다.'
    [[ $(realpath -e -- "$backup_root/$CODE") == "$backup_root/$CODE" ]] || die '백업 경로에 링크가 있습니다.'
    [[ $(stat -c '%u:%a' -- "$backup_root") == 0:700 && $(stat -c '%u:%a' -- "$backup_root/$CODE") == 0:700 ]] ||
        die '백업 경로는 root 소유의 0700 디렉터리여야 합니다.'
    BACKUP=$(mktemp -d "$backup_root/$CODE/$(date -u +%Y%m%dT%H%M%SZ).XXXXXXXX")
    BACKUP_ID=${BACKUP##*/}
    state init "$BACKUP" "$CODE"
    if declare -F fix_backup_init >/dev/null; then fix_backup_init || die '백업 정보를 기록하지 못했습니다.'; fi
    APPLIED=1
    fix_apply >&2
    CHANGED=true
    REASON=check_error
    run_check || die '적용 후 점검 결과를 읽지 못했습니다.'
    AFTER_CHECK=$CHECK_OUT
    if declare -F fix_verify_applied >/dev/null && ! fix_verify_applied; then
        REASON=apply_not_verified
        die '계획한 변경이 적용된 상태로 확인되지 않아 되돌립니다.'
    fi
    if (( NOT_RELOADED )); then
        OUTCOME=incomplete REASON=recheck_not_met
        return 1
    fi
    if (( CHECK_RC )); then
        if [[ ${FIX_KEEP_PARTIAL:-0} == 1 ]]; then
            # 계획한 변경은 적용됐지만 수동 조치가 남았다. 변경을 유지하고 롤백할 수 있게 봉인한다.
            seal_backup
            APPLIED=0
            OUTCOME=incomplete REASON=manual_action_required
            return 1
        fi
        OUTCOME=incomplete REASON=recheck_not_met
        return 1
    fi
    seal_backup
    OUTCOME=applied REASON=fix_applied
    return 0
}
