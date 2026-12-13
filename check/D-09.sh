#!/usr/bin/env bash
CODE=D-09
TITLE='일정 횟수의 로그인 실패 시 이에 대한 잠금정책 설정'
REASON='실패 횟수 잠금은 PostgreSQL 단독으로 판정할 수 없습니다. 인증 프록시, PAM/IdP, 방화벽 정책과 잠금 해제 절차를 확인하세요.'
exec python3 "$(dirname -- "$0")/manual_check.py" "$CODE" "$TITLE" "$REASON"
