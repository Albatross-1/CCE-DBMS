#!/usr/bin/env bash
CODE=D-15
TITLE='관리자 이외의 사용자가 오라클 리스너의 접속을 통해 리스너 로그 및 trace 파일에 대한 변경 제한'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"이 항목은 Oracle Listener 전용입니다. listener.ora에서 로그·trace 경로를 확인하고 해당 파일의 소유자와 접근 주체를 인벤토리화합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["이 항목은 Oracle Listener 전용입니다. listener.ora에서 로그·trace 경로를 확인하고 해당 파일의 소유자와 접근 주체를 인벤토리화합니다.","Oracle 운영 계정과 감사 수집 계정만 필요한 접근을 갖도록 권한을 조정하고, 일반 사용자에게 쓰기·삭제 권한을 주지 않습니다."],"verification_steps":["Oracle Listener를 재시작/재기동하지 않고 현재 로그·trace 파일의 소유권, 모드, ACL을 확인하고 변경 증적을 보관합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
