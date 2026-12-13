#!/usr/bin/env bash
CODE=D-19
TITLE='OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES를 FALSE로 설정'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"이 항목은 Oracle 전용입니다. Oracle에서 OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES의 현재값과 OS 인증 의존성을 확인합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["이 항목은 Oracle 전용입니다. Oracle에서 OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES의 현재값과 OS 인증 의존성을 확인합니다.","OS 인증을 명시적으로 승인하지 않는다면 세 파라미터를 FALSE로 설정합니다. 적용 범위(SPFILE/PFILE), RAC 노드별 설정 및 재기동 필요성을 제품 버전 문서로 확인합니다."],"verification_steps":["Oracle에서 `SHOW PARAMETER OS_ROLES` 및 REMOTE_OS_* 값을 확인하고 모든 인스턴스에서 FALSE인지 기록합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
