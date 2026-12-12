#!/bin/bash
# 통합 테스트 primary 초기화: 취약 상태(md5 기본값)와 복제 접속 규칙을 만든다. 테스트 컨테이너에서만 실행된다.
set -euo pipefail
cat >> "$PGDATA/postgresql.conf" <<'CONF'
password_encryption = md5
wal_level = replica
CONF
echo "host replication replicator samenet scram-sha-256" >> "$PGDATA/pg_hba.conf"
psql -v ON_ERROR_STOP=1 -v repl="$CCE_TEST_REPLICATION_PASSWORD" -v legacy="$CCE_TEST_LEGACY_PASSWORD" <<'SQL'
SET password_encryption = 'scram-sha-256';
CREATE ROLE replicator LOGIN REPLICATION PASSWORD :'repl';
SET password_encryption = 'md5';
CREATE ROLE legacy_app LOGIN PASSWORD :'legacy';
SQL
