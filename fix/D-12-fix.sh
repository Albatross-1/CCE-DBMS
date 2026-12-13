#!/usr/bin/env bash
CODE=D-12
TITLE='안전한 리스너 비밀번호 설정 및 사용'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"이 항목은 Oracle Listener 전용입니다. PostgreSQL이 대상이면 적용 제외 근거를 남깁니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["이 항목은 Oracle Listener 전용입니다. PostgreSQL이 대상이면 적용 제외 근거를 남깁니다.","Oracle 대상이면 listener.ora의 ADMIN_RESTRICTIONS 및 관리 인증 설정을 Oracle 버전별 벤더 지침에 맞춰 구성하고, 비밀번호·지갑 파일은 대화형/안전한 비밀 관리 절차로 갱신합니다."],"verification_steps":["Oracle에서 `lsnrctl status` 및 구성 파일 검토로 원격 관리 접근이 제한됐는지 확인하고 PostgreSQL 범위에서는 N/A 기록을 유지합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
