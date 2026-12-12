#!/usr/bin/env bash
# /fix/D-03-fix.sh
# D-03 비밀번호 사용기간 및 복잡도 — 조치
#
# 기준값 D-03.expiry_roles와 --role로 명시한 역할에만 VALID UNTIL = now + max_password_days를 건다.
# 명시가 없으면 아무것도 바꾸지 않는다. 이미 기간 안에 만료일이 있거나 이미 만료된 역할은 건드리지 않는다.
# 보호 역할(이름 postgres, rolsuper, rolreplication)과 복잡도 정책(passwordcheck)은 안내만 한다.
# 역할 변경은 복제되므로 primary에서만 실행하고 standby에서는 건너뛴다.
# [실행] sudo ALBATROSS_CCE_BASELINE='{"D-03":{"expiry_roles":[...],"max_password_days":90}}' \
#          bash fix/D-03-fix.sh [--dry-run | --apply --accept-access-impact [--role 역할]... | --rollback --backup-id ID]
CODE=D-03
TITLE='비밀번호 사용기간 설정'
FIX_REQUIRES_CONSENT=1
FIX_KEEP_PARTIAL=1
FIX_METADATA='{
  "mode": "auto",
  "description": "기준값 D-03.expiry_roles와 --role로 명시한 역할에만 VALID UNTIL을 현재 시각 + max_password_days로 설정합니다. 명시가 없으면 아무것도 바꾸지 않습니다. 이미 기간 안에 만료일이 있거나 이미 만료된 역할, 보호 역할(이름 postgres, rolsuper, rolreplication)은 바꾸지 않습니다. 복잡도 정책(passwordcheck)은 재시작이 필요해 안내만 합니다. primary에서만 실행합니다.",
  "impact": "만료일이 지나면 그 역할은 비밀번호로 로그인할 수 없어 앱·배치 서비스가 멈출 수 있습니다. 만료 전에 비밀번호를 바꾸고 VALID UNTIL을 다시 설정하는 절차가 필요합니다. 보호 역할이나 복잡도 정책이 남으면 결과는 incomplete입니다. 롤백은 같은 클러스터의 현재 primary에서 하며, 원래 만료일이 없던 역할은 VALID UNTIL infinity로 되돌립니다. 역할이 지워졌다 다시 만들어져 OID가 다르면 거부합니다.",
  "consent_flag": "--accept-access-impact",
  "inputs": [
    {
      "name": "role",
      "format": "역할 이름(반복 가능)",
      "description": "기준값 expiry_roles에 더해 만료일을 걸 역할",
      "example": "app_batch",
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
    pg_role_plan plan-expiry "${ROLE_ARGS[@]+"${ROLE_ARGS[@]}"}"
    local kind name sessions until days reason
    while IFS=$'\t' read -r kind name sessions until days reason; do
        [[ -n $kind ]] || continue
        case $kind in
            target)
                TARGETS+=("$name")
                CHANGES+=("$name: VALID UNTIL ${until/#-/없음} -> 현재 시각 + max_password_days ($reason)") ;;
            ok) log "$name: $reason, 기준 충족" ;;
            expired) log "[수동] $name: $reason. 비밀번호를 바꾼 뒤 운영자가 VALID UNTIL을 정하세요." ;;
            protected) log "[수동] $name: 보호 역할($reason)이라 바꾸지 않습니다. 만료일을 걸면 Patroni 복제·관리 접속이 멈출 수 있습니다." ;;
            nologin|no_password|missing) log "$name: $reason" ;;
            note) log "[수동] $reason" ;;
            *) die "알 수 없는 계획 상태입니다: $kind" ;;
        esac
    done <<< "$PG_PLAN"
    log "만료일 설정 대상 ${#TARGETS[@]}개: ${TARGETS[*]:-없음}"
    if (( ${#TARGETS[@]} )); then
        log "[주의] 만료일이 지나면 해당 역할은 비밀번호 로그인이 막힙니다. 만료 전에 비밀번호를 바꾸고 VALID UNTIL을 다시 설정하세요."
    fi
}

fix_apply() {
    local name
    for name in "${TARGETS[@]}"; do
        pg_logged expire "$BACKUP" "$CODE" "$name" || die "만료일을 설정하지 못했습니다: $name"
        log "[적용] $name: VALID UNTIL 설정"
    done
}

fix_main "$@"
