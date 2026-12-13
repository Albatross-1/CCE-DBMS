#!/usr/bin/env bash
CODE=D-09
TITLE='일정 횟수의 로그인 실패 시 이에 대한 잠금정책 설정'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"로그인 인증이 PostgreSQL, PAM, LDAP/IdP, 프록시 중 어디에서 처리되는지 확인하고 실패 횟수·잠금 시간·해제·알림 기준을 승인합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["로그인 인증이 PostgreSQL, PAM, LDAP/IdP, 프록시 중 어디에서 처리되는지 확인하고 실패 횟수·잠금 시간·해제·알림 기준을 승인합니다.","통제 지점에서 계정별 실패 제한을 구성합니다. PostgreSQL 앞단의 IP 차단만으로 계정 잠금 요구를 대체하지 말고, 잠금으로 인한 서비스 계정 장애와 관리자 복구 절차도 시험합니다."],"verification_steps":["테스트 계정으로 승인된 실패 횟수 초과 시험을 수행하고 잠금·해제·감사 이벤트를 확인해 증적을 남깁니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
