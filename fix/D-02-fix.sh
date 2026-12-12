#!/usr/bin/env bash
# /fix/D-02-fix.sh
# D-02 불필요 계정 제거 또는 잠금 — 조치
#
# 로그인 가능한 역할 중 기준값 D-02.allowed_roles와 보호 역할을 뺀 나머지를 ALTER ROLE ... NOLOGIN으로 잠근다.
# 보호 역할(이름 postgres, rolsuper, rolreplication)은 항상 제외한다. DROP과 세션 종료는 하지 않는다.
# 접속 세션이 있는 역할은 --role로 직접 지정한 경우에만 잠근다(사용 중인 앱 계정 보호).
# 역할 변경은 복제되므로 primary에서만 실행하고 standby에서는 건너뛴다.
# [실행] sudo ALBATROSS_CCE_BASELINE='{"D-02":{"allowed_roles":[...]}}' \
#          bash fix/D-02-fix.sh [--dry-run | --apply --accept-access-impact [--role 역할]... | --rollback --backup-id ID]
CODE=D-02
TITLE='불필요 계정 잠금'
FIX_REQUIRES_CONSENT=1
# --role로 일부만 잠그거나 보호 역할이 허용 목록 밖에 남아 재점검이 미충족이어도 적용한 잠금은 유지한다.
FIX_KEEP_PARTIAL=1
FIX_METADATA='{
  "mode": "auto",
  "description": "로그인 가능한 역할 중 기준값 D-02.allowed_roles에 없고 보호 역할(이름 postgres, rolsuper, rolreplication)도 아닌 역할을 ALTER ROLE ... NOLOGIN으로 잠급니다. 현재 접속 세션이 있는 역할은 --role로 이름을 직접 지정해야만 잠급니다. DROP은 하지 않습니다. primary에서만 실행하며 standby에서는 건너뜁니다. --role을 반복해 대상 일부로 좁힐 수 있습니다.",
  "impact": "잠근 역할로는 새로 로그인할 수 없어 그 역할을 쓰는 앱·배치·모니터링 접속이 실패할 수 있습니다. 잠가도 이미 연결된 세션은 끊기지 않으며 스크립트는 세션을 종료하지 않습니다. 미리보기에서 역할별 현재 접속 세션 수를 확인하세요. 세션 수는 primary의 pg_stat_activity 기준이라 standby의 읽기 전용 접속은 세지 않습니다. 세션이 있어 잠그지 않은 역할이 남아도 결과는 incomplete입니다. 보호 역할이 허용 목록 밖에 있으면 점검은 미충족으로 남고 결과는 incomplete입니다. 롤백은 같은 클러스터의 현재 primary에서 하며, 역할이 지워졌다 다시 만들어져 OID가 다르면 거부합니다.",
  "consent_flag": "--accept-access-impact",
  "inputs": [
    {
      "name": "role",
      "format": "역할 이름(반복 가능)",
      "description": "잠금 대상 중 이번에 잠글 역할. 생략하면 대상 전체",
      "example": "old_batch",
      "required": false
    }
  ]
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
source "$FIX_DIR/fix_pg.sh" || exit 3

ROLE_ARGS=()
TARGETS=()

fix_option() {
    case $1 in
        --role)
            [[ $# -ge 2 && -n $2 ]] || die '--role에 역할 이름을 지정하세요.'
            ROLE_ARGS+=("$2"); OPTION_USED=2 ;;
        *) die "알 수 없는 옵션: $1" ;;
    esac
}

fix_plan() {
    pg_primary_only || return 0
    pg_role_plan plan-lock "${ROLE_ARGS[@]+"${ROLE_ARGS[@]}"}"
    local kind name sessions until days reason protected=() allowed=() skipped=() in_use=() total=0
    while IFS=$'\t' read -r kind name sessions until days reason; do
        [[ -n $kind ]] || continue
        case $kind in
            target)
                TARGETS+=("$name")
                total=$((total + sessions))
                CHANGES+=("$name: LOGIN -> NOLOGIN (현재 접속 세션 ${sessions}개는 유지)") ;;
            protected) protected+=("$name($reason)") ;;
            allowed) allowed+=("$name") ;;
            skipped) skipped+=("$name") ;;
            in_use)
                in_use+=("$name")
                log "[수동] $name: 현재 접속 세션 ${sessions}개. 사용 중인 계정이라 --role $name 로 직접 지정해야 잠급니다." ;;
            *) die "알 수 없는 계획 상태입니다: $kind" ;;
        esac
    done <<< "$PG_PLAN"
    log "잠금 대상 ${#TARGETS[@]}개: ${TARGETS[*]:-없음}"
    log "보호 역할(항상 제외) ${#protected[@]}개: ${protected[*]:-없음}"
    log "허용 목록 역할 ${#allowed[@]}개: ${allowed[*]:-없음}"
    (( ! ${#skipped[@]} )) || log "--role로 제외한 대상 ${#skipped[@]}개: ${skipped[*]}"
    (( ! ${#in_use[@]} )) || log "사용 중이라 잠그지 않은 역할 ${#in_use[@]}개: ${in_use[*]}. 기준값 allowed_roles에 앱 계정(예: albatross_app)이 들어 있는지 확인하세요."
    if (( ${#TARGETS[@]} )); then
        log "[주의] NOLOGIN으로 잠가도 이미 연결된 세션은 끊기지 않습니다(대상 역할의 현재 세션 ${total}개). 스크립트는 세션을 종료하지 않습니다."
        log "  세션을 정리하려면 앱 영향을 확인한 뒤 운영자가 직접 처리하세요."
    fi
    (( ! ${#protected[@]} )) || log "  보호 역할이 허용 목록에 없으면 점검은 미충족으로 남습니다. 필요하면 기준값 allowed_roles에 추가하세요."
}

fix_apply() {
    local name
    for name in "${TARGETS[@]}"; do
        pg_logged lock "$BACKUP" "$CODE" "$name" || die "역할을 잠그지 못했습니다: $name"
        log "[적용] $name: NOLOGIN"
    done
}

fix_main "$@"
