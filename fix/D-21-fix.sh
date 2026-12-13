#!/usr/bin/env bash
CODE=D-21
TITLE='인가되지 않은 GRANT OPTION 사용 제한'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"GRANT OPTION 보유 역할, 객체 소유자, 권한을 다시 부여받은 하위 역할을 목록화하고 승인된 위임 체인을 확정합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["GRANT OPTION 보유 역할, 객체 소유자, 권한을 다시 부여받은 하위 역할을 목록화하고 승인된 위임 체인을 확정합니다.","불필요한 위임에 대해서만 객체별 `REVOKE GRANT OPTION FOR <privilege> ON <object> FROM <role>;`를 적용합니다. CASCADE는 하위 권한까지 제거할 수 있으므로 종속 권한을 모두 검토한 경우에만 사용합니다."],"verification_steps":["D-21에 승인된 D-21.allowed_grant_roles 기준을 제공하고 재점검합니다. 승인된 역할 외에 GRANT OPTION이 남지 않는지 확인합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
