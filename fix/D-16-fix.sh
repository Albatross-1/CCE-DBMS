#!/usr/bin/env bash
CODE=D-16
TITLE='Windows 인증 모드 사용'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"이 항목은 Windows DBMS 대상입니다. Linux PostgreSQL은 적용 제외 근거를 남기고 Windows 제품별 인증 모드를 식별합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["이 항목은 Windows DBMS 대상입니다. Linux PostgreSQL은 적용 제외 근거를 남기고 Windows 제품별 인증 모드를 식별합니다.","Windows 대상에서는 혼합 인증보다 기관 승인 Windows 통합 인증을 우선 검토하고, 서비스 계정과 도메인 정책·애플리케이션 연결 호환성을 확인한 뒤 제품별 절차로 전환합니다."],"verification_steps":["대상 제품의 인증 모드 화면/설정 및 실제 통합 인증 접속 시험을 증적으로 남깁니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
