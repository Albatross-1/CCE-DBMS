#!/usr/bin/env bash
CODE=D-19
TITLE='OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES를 FALSE로 설정'
REASON='OS_ROLES 및 REMOTE_OS_*는 Oracle 전용 파라미터입니다. PostgreSQL에는 해당 설정이 없어 적용 제외입니다.'
exec python3 "$(dirname -- "$0")/not_applicable.py" "$CODE" "$TITLE" "$REASON"
