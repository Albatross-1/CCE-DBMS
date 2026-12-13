#!/usr/bin/env bash
CODE=D-24
TITLE='Registry Procedure 권한 제한'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"이 항목은 Oracle Registry Procedure 전용입니다. PostgreSQL 대상이면 적용 제외 근거를 남깁니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["이 항목은 Oracle Registry Procedure 전용입니다. PostgreSQL 대상이면 적용 제외 근거를 남깁니다.","Oracle에서 DBMS_REGISTRY 관련 EXECUTE 권한과 PUBLIC·비 DBA GRANT를 조사하고, 승인된 DBA 계정만 필요 권한을 갖도록 제품별 REVOKE/GRANT를 적용합니다."],"verification_steps":["Oracle DBA_TAB_PRIVS/ROLE_TAB_PRIVS에서 대상 패키지 권한을 재조회하고 PUBLIC 및 비승인 계정의 EXECUTE가 제거됐는지 확인합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
