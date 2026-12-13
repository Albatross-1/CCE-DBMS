#!/usr/bin/env bash
CODE=D-23
TITLE='xp_cmdshell 사용 제한'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"이 항목은 SQL Server 전용입니다. PostgreSQL 대상이면 적용 제외 근거를 남깁니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["이 항목은 SQL Server 전용입니다. PostgreSQL 대상이면 적용 제외 근거를 남깁니다.","SQL Server 대상이면 `sys.configurations`에서 xp_cmdshell 상태와 호출 의존성을 확인합니다. 불필요하면 고급 옵션을 필요한 시간 동안 활성화하고 `sp_configure '"'"'xp_cmdshell'"'"', 0; RECONFIGURE;`를 적용한 뒤 고급 옵션을 원래대로 복구합니다."],"verification_steps":["SQL Server에서 xp_cmdshell 구성값이 0인지 확인하고 실행 권한이 사용자 역할에 남아 있지 않은지 점검합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
