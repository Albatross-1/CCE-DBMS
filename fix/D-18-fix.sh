#!/usr/bin/env bash
CODE=D-18
TITLE='응용프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"이 저장소의 PostgreSQL 범위에서는 Oracle식 PUBLIC Role 계정 항목이 적용 제외입니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["이 저장소의 PostgreSQL 범위에서는 Oracle식 PUBLIC Role 계정 항목이 적용 제외입니다.","Oracle 대상이라면 PUBLIC에 부여된 업무/DBA 역할을 식별해 필요한 계정·그룹에만 다시 부여한 뒤 불필요한 PUBLIC 역할 부여를 제거합니다."],"verification_steps":["Oracle role grant 목록에서 PUBLIC 부여가 제거됐는지와 앱의 개별 역할 매핑이 유지되는지 확인합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
