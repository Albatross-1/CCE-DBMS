#!/usr/bin/env bash
CODE=D-07
TITLE='root 권한으로 서비스 구동 제한'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"`systemctl show postgresql.service -p User -p ExecStart`와 `ps -eo user,pid,args | grep '"'"'[p]ostgres'"'"'`로 서비스 설정 및 실제 master 프로세스 UID를 확인합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["`systemctl show postgresql.service -p User -p ExecStart`와 `ps -eo user,pid,args | grep '"'"'[p]ostgres'"'"'`로 서비스 설정 및 실제 master 프로세스 UID를 확인합니다.","root로 실행 중이면 배포판의 PostgreSQL 서비스 유닛과 데이터 디렉터리 소유권을 확인해 전용 postgres OS 계정으로 실행되도록 수정합니다. 유닛을 직접 덮어쓰기 전에 drop-in 변경과 서비스 중단 계획을 검토합니다."],"verification_steps":["서비스 재시작 후 master 프로세스가 postgres UID로 실행되고 DB 연결·로그 기록이 정상인지 확인한 뒤 D-07을 다시 점검합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
