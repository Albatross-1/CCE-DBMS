#!/usr/bin/env bash
CODE=D-16
TITLE='Windows 인증 모드 사용'
REASON='Windows 인증 모드 항목입니다. 현재 점검 범위는 Linux PostgreSQL이므로 적용 제외입니다.'
exec python3 "$(dirname -- "$0")/not_applicable.py" "$CODE" "$TITLE" "$REASON"
