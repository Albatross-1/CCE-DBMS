#!/usr/bin/env bash
CODE=D-05
TITLE='비밀번호 재사용에 대한 제약 설정'
FIX_GUIDE_ONLY=1
FIX_METADATA='{"mode":"manual","guide_only":true,"description":"PostgreSQL 자체에는 일반적인 이전 비밀번호 재사용 차단 이력이 없으므로 인증 주체가 PostgreSQL인지 PAM·LDAP·IdP인지 먼저 구분합니다.","impact":"이 항목은 제품 설정이나 인증 정책에 영향을 줄 수 있으므로 승인된 운영 절차와 영향 범위를 확인한 뒤 조치하세요.","consent_flag":null,"inputs":[],"check_available":true,"command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"],"platform_commands":[{"platform":"운영자 수동 절차","command_template":["수동 조치 절차는 승인된 운영 계획에 따라 진행"],"rollback_command":["변경 전 상태로 복원하는 승인된 복구 절차를 따름"]}],"resolution_steps":["PostgreSQL 자체에는 일반적인 이전 비밀번호 재사용 차단 이력이 없으므로 인증 주체가 PostgreSQL인지 PAM·LDAP·IdP인지 먼저 구분합니다.","승인된 인증 제공자에서 비밀번호 이력 깊이와 거부 동작을 구성하고, 계정 복구·비상 계정 예외도 정책으로 정합니다. PostgreSQL만 사용한다면 통제 부재를 위험 수용 또는 보완 통제로 기록합니다."],"verification_steps":["인증 제공자 정책과 비밀값을 노출하지 않는 재사용 거부 시험 결과를 증적으로 보관하고, 수동 점검 기록을 갱신합니다."]}'
source "$(dirname -- "${BASH_SOURCE[0]}")/fix_common.sh" || exit 3
fix_main "$@"
