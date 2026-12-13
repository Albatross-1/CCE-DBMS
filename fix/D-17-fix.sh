#!/usr/bin/env bash
CODE=D-17
TITLE='Audit Table은 데이터베이스 관리자 계정에 접근하도록 제한'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"기관이 감사 대상으로 지정한 테이블·파티션과 DBA 역할을 목록화하고 각 DB의 소유자·GRANT를 대조합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["기관이 감사 대상으로 지정한 테이블·파티션과 DBA 역할을 목록화하고 각 DB의 소유자·GRANT를 대조합니다.","승인되지 않은 PUBLIC·일반 역할 권한만 해당 테이블에서 회수하고, 승인된 DBA 감사 역할에 필요한 권한을 부여합니다. 감사 수집 계정의 쓰기 권한은 별도로 최소화합니다."],"verification_steps":["비 DBA 테스트 계정의 감사 테이블 조회가 거부되는지와 DBA 역할의 승인된 읽기 경로가 유지되는지 확인합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
