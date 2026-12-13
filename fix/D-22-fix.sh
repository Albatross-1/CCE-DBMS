#!/usr/bin/env bash
CODE=D-22
TITLE='데이터베이스의 자원 제한 기능을 TRUE로 설정'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"기관 기준으로 연결 수, statement_timeout, idle transaction timeout 등 필요한 자원 제한과 역할별 예외를 확정합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["기관 기준으로 연결 수, statement_timeout, idle transaction timeout 등 필요한 자원 제한과 역할별 예외를 확정합니다.","승인값을 D-22.required_settings에 기록하고 PostgreSQL 설정 또는 역할별 제한을 구성합니다. 전역 제한은 배치·장기 트랜잭션·관리 작업에 미치는 영향을 staging에서 확인한 뒤 적용합니다."],"verification_steps":["승인된 D-22.required_settings 기준으로 점검을 다시 실행하고 `SHOW` 또는 `pg_roles`의 역할별 설정을 실제값과 대조합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
