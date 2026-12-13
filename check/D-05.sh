#!/usr/bin/env bash
CODE=D-05
TITLE='비밀번호 재사용에 대한 제약 설정'
REASON='PostgreSQL에는 일반 비밀번호 재사용 이력 정책이 기본 제공되지 않습니다. 승인된 PAM·LDAP·IdP 정책과 재설정 이력을 확인하세요.'
exec python3 "$(dirname -- "$0")/manual_check.py" "$CODE" "$TITLE" "$REASON"
