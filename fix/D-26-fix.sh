#!/usr/bin/env bash
# /fix/D-26-fix.sh
# D-26 감사 기록 정책 설정 — 조치
#
# 기준값 ALBATROSS_CCE_BASELINE의 "D-26".required_settings에 명시한 설정만 이 노드에 적용한다.
# reload로 적용되는 설정은 ALTER SYSTEM + reload, 재시작이 필요한 설정(logging_collector 등)은 바꾸지 않고 안내한다.
# ALTER SYSTEM 값은 노드별 postgresql.auto.conf에만 저장되므로 primary와 standby 모두에서 실행한다.
# log_statement를 ddl·mod·all로, log_min_duration_statement를 -1이 아닌 값으로 바꿀 때만 --accept-access-impact가 필요하다.
# [실행] sudo ALBATROSS_CCE_BASELINE='{"D-26":{"required_settings":{...}}}' bash fix/D-26-fix.sh [--dry-run | --apply | --rollback --backup-id ID]
CODE=D-26
TITLE='감사 기록 정책 설정'
# reload 가능한 설정은 적용했지만 재시작이 필요한 설정이 남은 경우에도 적용분은 유지한다.
FIX_KEEP_PARTIAL=1
FIX_METADATA='{
  "mode": "auto",
  "description": "기준값 D-26.required_settings에 명시한 감사 로그 설정 중 reload로 적용되는 설정만 이 노드에 ALTER SYSTEM + reload로 적용합니다. 기본값은 스스로 정하지 않고, 기준값이 없으면 변경하지 않습니다. Patroni 클러스터는 노드마다 실행하고, 영구 반영은 patronictl edit-config로 DCS postgresql.parameters에도 넣습니다.",
  "impact": "log_statement를 ddl·mod·all로 바꾸거나 log_min_duration_statement를 -1이 아닌 값으로 바꿀 때만 --accept-access-impact가 필요합니다. 이 값에서는 ALTER ROLE ... PASSWORD 같은 문장이나 실행 문장 전체가 비밀번호째 PostgreSQL 로그와 Loki에 남을 수 있고, 로그 양이 늘어 디스크가 찰 수 있습니다. 동의가 필요한지는 미리보기 결과의 consent_required와 consent_flag로 확인합니다. logging_collector 등 재시작이 필요한 설정은 바꾸지 않고 pending_restart로 안내하며 결과는 incomplete입니다. logging_collector=on이면 로그가 journald 대신 파일로 가서 Telegraf→Loki 수집이 끊기므로 수집 경로를 먼저 바꿔야 합니다. 숫자 설정은 pg_settings의 setting과 unit으로 비교하므로 60s와 1min은 같은 값입니다. 설정 롤백은 백업한 노드에서만 할 수 있습니다.",
  "consent_flag": null,
  "inputs": []
}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
source "$FIX_DIR/fix_pg.sh" || exit 3

SET_NAMES=()
SET_VALUES=()

fix_plan() {
    local output rc=0 name current target context pending status consent notation notations=()
    local dcs=() restart=() consent_targets=()
    pg_load_node || die 'PostgreSQL 노드 상태를 확인하지 못했습니다.'
    output=$(pgstate plan-settings "$CODE" required_settings 2>&1) || rc=$?
    if (( rc == 2 )); then
        REASON=baseline_missing
        die "$output"
    elif (( rc )); then
        die "설정 계획을 만들지 못했습니다: $output"
    fi
    while IFS=$'\t' read -r name current target context pending status consent notation; do
        [[ -n $name ]] || continue
        case $status in
            ok)
                log "$name=$current 기준값과 같습니다." ;;
            set)
                CHANGES+=("$name: $current -> $target (이 노드 ALTER SYSTEM + reload, context=$context)")
                SET_NAMES+=("$name"); SET_VALUES+=("$target")
                dcs+=("$name=$target")
                [[ $consent != true ]] || consent_targets+=("$name=$target") ;;
            restart)
                restart+=("$name=$target")
                log "$name: $current -> $target 은 재시작이 필요합니다(context=$context)." ;;
            missing)
                log "[수동] $name 설정이 없습니다. 확장 모듈(shared_preload_libraries)이 적재됐는지 확인하세요." ;;
            *)
                die "알 수 없는 계획 상태입니다: $status" ;;
        esac
        [[ $pending != true ]] || log "[pending_restart] $name: 바뀐 설정이 재시작을 기다리고 있습니다."
        if [[ $notation == true ]]; then
            if [[ $status == ok ]]; then
                notations+=("$name: 기준값 '$target'과 현재값 '$current'은 같은 값이지만 표기가 다릅니다.")
            else
                notations+=("$name: 적용 뒤 SHOW 표시값이 기준값 '$target'과 다르게 보일 수 있습니다.")
            fi
        fi
    done <<< "$output"

    # 점검은 logging_collector=on을 항상 요구한다. 기준값에 없으면 스스로 정하지 않고 안내만 한다.
    if [[ " ${restart[*]} " != *" logging_collector="* ]]; then
        pg_read_setting logging_collector || die 'logging_collector를 읽지 못했습니다.'
        if [[ $PG_VALUE != on ]]; then
            log "[수동] 점검은 logging_collector=on을 요구합니다(현재 $PG_VALUE). 재시작이 필요한 설정이라 바꾸지 않습니다."
            log "  기관 정책에 맞으면 기준값 required_settings에 넣거나 운영자가 DCS에 반영한 뒤 재시작하세요."
            log "  $PG_TELEGRAF_NOTE"
        fi
    fi
    if (( ${#notations[@]} )); then
        log "[주의] 점검(check/D-26.sh)은 SHOW 표시값을 문자열로 비교합니다. 기준값을 PostgreSQL 표시 형식(예: 1min, 10MB, on)으로 적지 않으면 적용 뒤에도 점검이 미충족일 수 있습니다."
        for notation in "${notations[@]}"; do log "  $notation"; done
    fi
    if (( ${#consent_targets[@]} )); then
        require_consent "${consent_targets[*]}: 비밀번호가 든 문장이나 실행 문장 전체가 PostgreSQL 로그와 Loki에 남을 수 있고 로그 양이 늘어 디스크가 찰 수 있습니다."
    fi
    (( ! ${#restart[@]} )) || pg_restart_hint "${restart[@]}"
    (( ! ${#dcs[@]} )) || pg_dcs_hint "${dcs[@]}"
}

fix_apply() {
    local i
    for i in "${!SET_NAMES[@]}"; do
        pg_set_setting "${SET_NAMES[i]}" "${SET_VALUES[i]}"
    done
}

fix_main "$@"
