#!/usr/bin/env bash
CODE=D-13
TITLE='불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"`odbcinst -q -s`와 `odbcinst -q -d` 및 애플리케이션 인벤토리로 DSN·드라이버의 사용 부서와 종속 작업을 확인합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["`odbcinst -q -s`와 `odbcinst -q -d` 및 애플리케이션 인벤토리로 DSN·드라이버의 사용 부서와 종속 작업을 확인합니다.","소유자 확인과 변경 승인 후 미사용 DSN/드라이버만 OS 패키지·ODBC 관리 도구에서 제거합니다. 데이터 원본을 일괄 삭제하지 않습니다."],"verification_steps":["ODBC 인벤토리와 D-13 점검을 다시 실행하고, 남은 DSN의 업무 소유자 기록을 확인합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
