# CCE-DBMS

2026년 한국인터넷진흥원 상세가이드의 DBMS 점검 항목입니다(594~595쪽). 작업을 맡으면 담당자 열에 이름을 적습니다.

| 코드 | 항목 | 담당자 |
| --- | --- | --- |
| D-01 | 기본 계정의 비밀번호, 정책 등을 변경하여 사용 | |
| D-02 | 데이터베이스의 불필요 계정을 제거하거나, 잠금설정 후 사용 | |
| D-03 | 비밀번호의 사용기간 및 복잡도를 기관의 정책에 맞도록 설정 | |
| D-04 | 데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용 | |
| D-05 | 비밀번호 재사용에 대한 제약 설정 | |
| D-06 | DB 사용자 계정을 개별적으로 부여하여 사용 | |
| D-07 | root 권한으로 서비스 구동 제한 | |
| D-08 | 안전한 암호화 알고리즘 사용 | |
| D-09 | 일정 횟수의 로그인 실패 시 이에 대한 잠금정책 설정 | |
| D-10 | 원격에서 DB 서버로의 접속 제한 | |
| D-11 | DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정 | |
| D-12 | 안전한 리스너 비밀번호 설정 및 사용 | |
| D-13 | 불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용 | |
| D-14 | 데이터베이스의 주요 설정파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정 | |
| D-15 | 관리자 이외의 사용자가 오라클 리스너의 접속을 통해 리스너 로그 및 trace 파일에 대한 변경 제한 | |
| D-16 | Windows 인증 모드 사용 | |
| D-17 | Audit Table은 데이터베이스 관리자 계정에 접근하도록 제한 | |
| D-18 | 응용프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정 | |
| D-19 | OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES를 FALSE로 설정 | |
| D-20 | 인가되지 않은 Object owner의 제한 | |
| D-21 | 인가되지 않은 GRANT OPTION 사용 제한 | |
| D-22 | 데이터베이스의 자원 제한 기능을 TRUE로 설정 | |
| D-23 | xp_cmdshell 사용 제한 | |
| D-24 | Registry Procedure 권한 제한 | |
| D-25 | 주기적 보안 패치 및 벤더 권고 사항 적용 | |
| D-26 | 데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정 | |

## 전체 점검·보고서 실행

지원 DBMS는 PostgreSQL입니다. 설치된 PostgreSQL 버전을 런타임에 조회하며, 저장소의 통합 테스트는 PostgreSQL 16을 대상으로 합니다. 다른 주요 버전은 통합 검증 범위로 주장하지 않습니다. Oracle Listener, SQL Server, Windows 전용 항목은 PostgreSQL 대상에서 `not_applicable`로 표시합니다. 이 저장소는 Oracle·SQL Server·Windows 점검을 구현하지 않습니다.

26개 항목을 한 번 실행하고 공통 결과 구조로 받으려면 다음을 사용합니다. 점검은 읽기 전용이고, 조치 스크립트는 `--describe`만 호출합니다.

```bash
python3 check/run_all.py --baseline cce-baseline.json --format json --output cce-report.json
python3 check/run_all.py --input cce-report.json --format html --output cce-report.html
python3 check/run_all.py --input cce-report.json --format xlsx --output cce-report.xlsx
```

기준값은 `--baseline` 파일 또는 기존 `ALBATROSS_CCE_BASELINE` 환경 변수에서 읽습니다. `--code D-03 --code D-26`처럼 필요한 항목만 실행할 수도 있습니다. 점검 실패가 있으면 종료 코드 1, 수동 확인이나 수집 오류가 있으면 2, 그 외에는 0입니다. 출력 파일은 JSON 보고서와 같은 정규화 결과를 사용합니다.

JSON 보고서는 `schema_version: 2`이며 각 항목에 ID·제목·중요도 필드·판정·근거·현재 상태·기준값·실제값·위반 상세·조치 방식·조치 스크립트와 가이드·재시작 요구·주의사항·점검 시각·출처·노드 정보를 담습니다. 기준 문서나 기관 정책에서 중요도 등급을 찾지 못한 항목은 등급을 임의로 만들지 않고 `severity: null`과 `severity_basis`를 제공합니다. 직접 `check/D-XX.sh`를 실행하는 기존 소비자는 `schema_version: 1` 결과를 계속 받습니다.

각 HA 노드에서 JSON 보고서를 만든 다음 비교 보고서로 합칠 수 있습니다. 노드 호스트명, DB 역할, 클러스터 ID, PostgreSQL 버전 및 관찰 대상별 값 차이를 표시합니다.

```bash
python3 check/run_all.py --baseline cce-baseline.json --format json --output writer.json
python3 check/run_all.py --baseline cce-baseline.json --format json --output replica.json
python3 check/run_all.py --merge writer.json replica.json --format html --output node-comparison.html
```

`check/controls.json`은 전체 항목의 지원 범위, 판정 방법, 기준값, 자동·수동 조치 방식, 노드 범위 및 출처 정보를 관리합니다. 전수 구현 현황과 남은 제약은 [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md)에 기록합니다.

### HTML 상세 보기

HTML 파일의 **상세 보기**를 선택하면 판정 근거, 현재 상태, 노드 비교와 출처를 확인할 수 있습니다. 브라우저에서 스크립트나 대화상자를 지원하지 않으면 표 안에서 펼쳐집니다. 수정 예시가 있는 경우 팝업에서 복사할 수 있습니다. 클립보드 접근이 제한되면 선택된 텍스트를 직접 복사하세요. 보고서는 DB 변경을 실행하지 않습니다.

D-05·09·17은 외부 증빙을 확인하는 안내를 표시합니다. D-07·13·21·22는 관찰 결과와 수집 상태에 따라 검토 방법을 안내합니다. D-12·15·16·18·19·23·24는 대상 제품과 적용 제외 근거를 제공하며 수정 예시를 만들지 않습니다.

## 점검 스크립트 (check/)

`check/`에는 D-01~D-26 항목별 PostgreSQL 점검 스크립트가 있습니다. 기준값이나 외부 증적이 필요한 경우 결과를 `unknown`으로 반환하며, PostgreSQL 범위 밖인 Oracle·SQL Server·Windows 전용 항목은 `not_applicable`로 표시합니다. D-05, D-09, D-17은 외부 인증 정책이나 운영 증적을 확인해야 하므로 수동 점검입니다.

D-21은 허용할 위임 역할을, D-22는 기관에서 승인한 자원 제한값을 `ALBATROSS_CCE_BASELINE`에 지정합니다.

```json
{
  "D-21": {"allowed_grant_roles": ["dba"]},
  "D-22": {"required_settings": {
    "statement_timeout": "30s",
    "idle_in_transaction_session_timeout": "60s"
  }}
}
```

### 결과 JSON의 observations와 verdict_reason

D-01, D-02, D-03, D-04, D-06, D-08, D-10, D-11, D-14, D-20, D-25, D-26 check는 결과에 두 필드를 더 넣습니다. `schema_version`은 1 그대로이고 `status`, `evidence`, 종료 코드는 바뀌지 않습니다.

```json
{"schema_version": 1, "code": "D-26", "status": "fail", "evidence": "...",
 "verdict_reason": "log_statement가 기관 감사 기록 정책(required_settings)과 달라 취약입니다.",
 "observations": [
   {"target": "log_statement", "current": "none", "expected": "ddl", "ok": false,
    "note": "SQL 문 기록 범위, 기관 정책(required_settings), 노드별 설정", "decisive": true}]}
```

- `verdict_reason`: 판정 이유 한 문장이며 600자를 넘지 않습니다(mgmt가 600자에서 자릅니다). 대상 이름은 최대 3개, 200자 안에서만 적고 나머지는 "외 N개"로 줄입니다. 이름 뒤 조사는 받침에 맞춰 고르고, 영문으로 끝나 읽는 소리를 알 수 없으면 `(이)가`처럼 적습니다. 양호는 왜 양호인지, 취약은 어떤 설정 때문인지 적습니다. `unknown`은 사람이 무엇을 확인해야 하는지와 어느 기준값을 넣으면 자동 판정되는지 적습니다. 이유에 나오는 대상은 모두 `decisive: true`인 행에 있습니다.
- `observations`: 판정과 관계없이 판정에 쓴 현재 상태를 대상별로 담습니다. 최대 30개이며 문자열은 200자까지입니다. 넘치면 29개 뒤에 `{"target": "(생략)", "current": "N개 더 있음", ...}`을 붙입니다. 순서는 `decisive` 행, `ok: false` 행, 나머지입니다.
  - `current`, `expected`는 문자열입니다. `expected`는 기준이 없으면 `null`입니다.
  - `ok`는 기준을 충족하면 `true`, 어기면 `false`, 판단할 수 없으면 `null`입니다. 기준값이 없으면 `null`입니다.
  - `decisive`는 판정을 정한 행이면 `true`입니다. 취약이면 기준을 어긴 행, 양호면 기준을 만족시킨 핵심 행, `unknown`이면 사람이 판단해야 할 사실(빠진 기준값 행 포함)입니다.
  - 수집 오류로 `unknown`이면 `observations`는 `[]`입니다.
- 비밀번호·해시·접속 문자열·인증서·키 내용은 넣지 않습니다. 대신 넣는 정보는 다음과 같습니다.
  - 비밀번호: 저장 여부(D-01)와 개수(D-08)
  - D-06 원격 세션: 개수만 넣고 주소는 넣지 않습니다.
  - D-26: 이름에 `conninfo`, `password`, `key`, `command` 등이 들어간 설정은 값 대신 `(값 숨김)`을 넣습니다. `evidence`에도 같은 규칙을 적용하며, 판정(`status`)은 바뀌지 않습니다.
- albatross-mgmt는 verdict_reason과 observations를 DBMS 항목 상세의 '현재 상태' 표로 보여 줍니다. `evidence_items`는 mgmt가 evidence 뒤에 덧붙이는 필드라서 이 이름은 쓰지 않습니다.

### 결과 JSON의 fix_snippet

같은 12개 check는 `fix_snippet`도 넣습니다. 고쳐야 할 부분만 담은 짧은 조각이며, 기존 `status`, `evidence`, `verdict_reason`, `observations`와 종료 코드는 그대로입니다. 조각은 수집한 `observations` 행과 기준값만 보고 만들기 때문에 조각을 만들다 실패해도 `fix_snippet`만 `null`이 됩니다.

```json
"fix_snippet": {"language": "sql", "title": "허용 목록 밖 로그인 역할 잠금",
  "lines": ["-- 실행: writer(primary)에서만 | 재시작: 불필요",
            "-- 주의! \"replicator\"는 보호 역할(postgres·슈퍼유저·복제)이라 자동 조치하지 않습니다. ... (현재: 로그인 가능, allowed_roles에 없음)",
            "ALTER ROLE \"intruder\" NOLOGIN;   -- 현재: 로그인 가능, allowed_roles에 없음"]}
```

- `language`는 `sql`, `ini`(pg_hba 줄), `json`, `shell` 중 하나입니다. 첫 줄은 실행 위치(writer만 또는 모든 노드)와 재시작 필요 여부를 적은 주석입니다.
- 양호하면 `null`입니다. D-08·D-11·D-20은 수동 확인 시 실행 명령 없이 재점검 안내를 제공합니다. 나머지 항목은 수집 오류 시 조각이 없을 수 있습니다. 취약이면 기준을 어긴 대상만 고치는 줄을 넣고, 실행 줄마다 끝에 `현재:` 주석으로 지금 값을 붙입니다.
- 기준값이 없어 `unknown`이면 `cce-baseline.json`에 넣을 JSON 조각을 줍니다(D-02, D-03, D-04, D-06, D-10, D-25). D-02·D-04·D-06 조각은 현재 상태로 채우므로 제목에 "현재 상태를 그대로 승인하는 값입니다. 불필요한 항목을 빼고 넣으세요"를 적습니다. D-03·D-10·D-25는 예시값이나 자리표시자를 넣습니다. `//` 주석은 지우고 넣어야 합니다.
- 자동 조치가 위험한 대상은 실행 줄 없이 `주의!` 주석만 남깁니다. 보호 역할(postgres·슈퍼유저·복제), SUPERUSER·REPLICATION 회수, D-06의 postgres 원격 사용, D-20의 소유자 변경, D-26의 `logging_collector`(켜면 로그가 파일로 가서 Telegraf→Loki 수집이 끊김), D-26의 값 숨김 설정이 여기에 해당합니다. D-10의 loopback(127.0.0.0/8, ::1/128) trust 규칙은 Patroni·로컬 복제가 쓸 수 있어 `주의!`로만 남기고, 원격 주소 규칙만 고친 줄을 줍니다. D-14는 `chmod` 줄만 주고, 소유자가 root·postgres가 아니면 `chown` 대신 `주의!`로 확인을 요청합니다. D-25는 재시작 순서를 `주의!`로 적고, 패키지 명령 위에 이름을 먼저 확인하는 주석 (`rpm -qa 'postgresql*'`, Debian 계열은 `dpkg -l 'postgresql*'`)을 넣습니다.
- D-03의 `VALID UNTIL` 줄은 점검 날짜에 `max_password_days`를 더한 날짜를 쓰고, 만료 전에 비밀번호를 바꾸지 않으면 앱 접속이 끊긴다는 `주의!`를 함께 붙입니다.
- 비밀번호·해시·접속 문자열·키는 넣지 않습니다. 비밀번호를 바꿔야 하면 psql의 `\password 역할명`만 안내합니다. mgmt의 `SECRET_PATTERNS`와 SQL 비밀번호 상수(`PASSWORD '…'`) 가운데 하나라도 걸리면 조각 전체를 `null`로 바꿉니다. D-06 원격 세션은 개수만 적습니다.
- 최대 20줄, 줄당 200자입니다. 넘치면 줄인 자리에 "… 외 N줄은 현재 상태 표(observations)를 참고해 같은 방식으로 고치세요." 줄을 넣습니다. D-26의 `SELECT pg_reload_conf();`와 JSON 닫는 괄호는 잘리지 않습니다.
- 역할·DB 이름은 큰따옴표로, 문자열은 작은따옴표로, 파일 경로는 셸 인용으로 감쌉니다.

## 조치 스크립트 (fix/)

`check/`의 PostgreSQL 점검 항목에 대응하는 조치 스크립트입니다. 계약(옵션, 출력 JSON, 종료 코드, 백업 ID)은 CCE-UNIX `fix/`의 `contract_version 2`와 같습니다.

```bash
sudo bash fix/D-08-fix.sh                 # 미리보기(기본, 변경 없음)
sudo bash fix/D-08-fix.sh --apply
sudo bash fix/D-08-fix.sh --rollback --backup-id "$backup_id"
bash fix/D-08-fix.sh --describe           # 권한 없이 처리 방식·영향·명령 템플릿 JSON
```

### 항목별 처리 방식

| 항목 | 방식 | 동의 | 실행 노드 | 상태 |
|---|---|---|---|---|
| D-01 | 수동 안내(guide_only) | - | - | **구현** |
| D-02 | 자동: 허용 목록 밖 로그인 역할을 NOLOGIN | `--accept-access-impact` | primary | **구현** |
| D-03 | 자동: 명시한 역할에만 VALID UNTIL | `--accept-access-impact` | primary | **구현** |
| D-04 | 수동 안내(manual_only) | - | - | **구현** |
| D-06 | 수동 안내(manual_only) | - | - | **구현** |
| D-08 | 자동: `password_encryption=scram-sha-256` | 없음 | 노드마다 | **구현** |
| D-10 | 수동 안내(guide_only) | - | - | **구현** |
| D-11 | 수동 안내(manual_only) | - | - | **구현** |
| D-14 | 자동: 주요 파일 권한 비트 축소 | 없음 | 노드마다 | **구현** |
| D-20 | 수동 안내(manual_only) | - | - | **구현** |
| D-25 | 수동 안내(manual_only) | - | - | **구현** |
| D-26 | 자동: 기준값 `required_settings` 중 reload 가능한 설정 | 조건부: `log_statement`를 `ddl`·`mod`·`all`로, `log_min_duration_statement`를 `-1`이 아닌 값으로 바꿀 때만 | 노드마다 | **구현** |

- **D-10을 수동 안내로 두는 이유:** `cce_remediation_requirements.json`은 D-10에 `postgresql_setting`과 `managed_block`을 허용하지만, Patroni 환경에서는 둘 다 쓸 수 없습니다. `listen_addresses`는 Patroni가 `postgresql.listen` 값으로 기동 인자에 넣기 때문에 `ALTER SYSTEM`보다 우선합니다. `pg_hba.conf`도 Patroni가 관리하며, 이 저장소의 조치 스크립트는 이 파일을 직접 고치지 않습니다. 그래서 허용 CIDR 밖의 규칙은 `patroni.yml`이나 `patronictl edit-config`의 `pg_hba` 값을 운영자가 고치도록 안내합니다.
- **D-01을 수동 안내로 두는 이유:** `postgres`를 NOLOGIN으로 바꾸면 Patroni가 멈춥니다. 비밀번호를 정하려면 비밀 값이 필요하고, trust 규칙을 지우려면 `pg_hba`를 고쳐야 합니다.

### 공통 규칙

- 접속은 check와 같습니다. `runuser -u postgres -- psql -h /var/run/postgresql`로 접속하고 비밀번호를 쓰지 않습니다. 경로는 하드코딩하지 않고 실행 중인 서버에서 `config_file`, `hba_file`, `data_directory`를 조회합니다.
- `postgresql.conf`, `pg_hba.conf`, `patroni.yml`(인증 정보·etcd 인증서)은 읽거나 고치지 않습니다. 설정은 `ALTER SYSTEM`과 `pg_reload_conf()`로만 바꾸고, **재시작은 하지 않습니다**. `context`가 `postmaster`인 설정(`logging_collector`, `shared_preload_libraries` 등)은 안내와 `pending_restart` 표시로 남깁니다.
- 계정·권한 변경(D-02, D-03)은 복제되므로 primary에서만 실행합니다. standby에서는 `outcome: no_change`, `reason_code: standby_skipped`, 종료 코드 0으로 건너뜁니다. 판정은 결과의 `after`/`before` 점검으로 합니다.
- 설정 변경(D-08, D-26)은 노드마다 실행합니다. `ALTER SYSTEM` 값은 그 노드의 `postgresql.auto.conf`에만 저장되고 복제되지 않습니다. 결과의 `message`에 영구 반영용 예시 `sudo /opt/albatross-patroni/bin/patronictl -c /etc/albatross/db-ha/patroni.yml edit-config -p 이름=값`을 함께 출력합니다. 이 명령은 운영자가 직접 실행합니다.
- 위 두 경로는 albatross-mgmt `ansible/deployment/deploy-patroni-bootstrap.yml`이 배치하는 값입니다. 설정 파일 경로는 `dest:`, venv 경로는 `virtualenv:` 항목이며, `templates/patroni-bootstrap.service.j2`의 `ExecStart`도 같은 경로를 씁니다. 스크립트는 이 파일을 읽지 않고 안내 문구에만 씁니다. 다른 방식으로 설치한 서버에서는 `systemctl cat patroni.service`의 `ExecStart` 줄에서 patroni 실행 파일과 설정 파일 경로를 확인한 뒤 바꿔 입력합니다.
- 일부만 조치되는 항목(D-03, D-08, D-26)은 계획한 변경이 적용돼 있으면 유지합니다. 결과는 `outcome: incomplete`, `reason_code: manual_action_required`, 종료 코드 1이며 백업 ID로 롤백할 수 있습니다. 계획한 값이 적용되지 않았으면 자동으로 복구합니다.
- 결과 JSON은 CCE-UNIX `contract_version 2`의 필드를 그대로 두고 두 필드를 더합니다. `contract_version`은 2 그대로입니다.
  - `consent_required`(true/false): 이번 실행의 계획에 동의가 필요한지 나타냅니다. 항상 동의가 필요한 항목(D-02, D-03)은 항상 true입니다. 조건부 항목(D-26)은 계획에 해당 변경이 있을 때만 true입니다.
  - `consent_flag`: `consent_required`가 true이면 `--accept-access-impact`, 아니면 `null`입니다.
  - 미리보기, 거부, 적용, 롤백 등 모든 결과에 들어갑니다. 기존 필드만 읽는 소비자에는 영향이 없습니다.
- 기준값은 check와 같은 `ALBATROSS_CCE_BASELINE` 환경 변수에서 읽습니다. 필요한 기준값이 없으면 변경하지 않고 종료 코드 2를 반환합니다.

### 백업과 롤백

- 백업은 `/var/backups/kisa/<항목>/<백업-ID>/manifest.json`에 둡니다. 경로는 root 소유 0700이어야 하며 `--backup-root`로 바꿀 수 있습니다. 파일 기록은 `files`, PostgreSQL 기록은 `pg`(`node`, `settings`, `roles`)에 저장합니다.
- 설정 기록에는 `postgresql.auto.conf`에 원래 값이 있었는지가 함께 남습니다. 원래 값이 없었으면 롤백할 때 `ALTER SYSTEM RESET`을 실행합니다.
- 적용 이후 값이 바뀌었거나 다른 클러스터이면 롤백을 거부합니다. 같은 클러스터인지는 `system_identifier`로 판단합니다. 이 값은 primary와 standby가 같아서 노드 구분에는 쓰지 않습니다.
- **설정 롤백(`ALTER SYSTEM`)은 백업한 노드에서만 할 수 있습니다.** 같은 노드인지는 hostname과 `/etc/machine-id`로 판단합니다.
- **역할 롤백(D-02, D-03)은 같은 클러스터의 현재 primary에서 할 수 있습니다.** hostname이 달라도 됩니다.
- **failover 뒤의 역할 롤백:** manifest는 조치를 실행한 예전 primary의 디스크에 남아 있습니다. 새 primary에서 롤백하려면 아래 순서를 따릅니다.
  1. 예전 primary에서 `/var/backups/kisa/<항목>/<백업-ID>/` 디렉터리를 통째로 복사합니다. 예: `sudo tar -C /var/backups/kisa -cf - <항목>/<백업-ID>`
  2. 새 primary의 같은 경로에 풀고, root 소유와 권한(디렉터리 0700)을 맞춥니다. 예: `sudo install -d -m 0700 /var/backups/kisa/<항목>` 후 `sudo tar -C /var/backups/kisa -xpf -`, `sudo chown -R root:root /var/backups/kisa/<항목>/<백업-ID>`
  3. 새 primary에서 `sudo bash fix/<항목>-fix.sh --rollback --backup-id <백업-ID>`를 실행합니다.

  설정 백업을 옮기면 hostname이 달라서 거부됩니다. 설정은 그 노드에만 있으므로 예전 노드에서 롤백합니다.

### 실제 배포 계정

albatross-mgmt가 배포하는 PostgreSQL 계정은 다음과 같습니다.

| 계정 | 용도 | 근거(albatross-mgmt) |
|---|---|---|
| `postgres` | Patroni 슈퍼유저 | `ansible/deployment/templates/patroni-bootstrap.yml.j2`의 `authentication.superuser` |
| `albatross_replicator` | 복제 | 같은 파일의 `authentication.replication` |
| `albatross_app` | 앱 DB 계정 | `ansible/audit/files/postgres_recovery.py`가 `--role`로 만드는 앱 계정, `docs/operations/lifecycle.md` |

check 예시 기준값은 앱 계정을 `app`으로 적고 있습니다. 이 값을 그대로 쓰면 `albatross_app`이 D-02 잠금 대상이 되고, 잠긴 뒤 앱이 다시 접속할 때 서비스가 멈춥니다. **D-02 기준값 `allowed_roles`에는 `albatross_app`을 반드시 넣어야 합니다.** `postgres`와 `albatross_replicator`는 보호 역할이라 목록에 없어도 잠그지 않지만, 목록에 없으면 점검이 미충족으로 남습니다.

### D-02, D-03 공통 (계정 변경)

- primary에서만 실행합니다. standby면 `outcome: no_change`, `reason_code: standby_skipped`, 종료 코드 0으로 끝납니다. primary 여부를 확인하지 못하면 종료 코드 2입니다.
- 항상 `--accept-access-impact`가 필요합니다. 미리보기와 거부 결과에는 `consent_required: true`가 들어갑니다.
- 보호 역할은 항상 제외합니다. 이름이 `postgres`이거나, `rolsuper` 또는 `rolreplication`이 true인 역할입니다. 미리보기에는 대상 목록과 보호 목록이 함께 나옵니다.
- 역할 이름은 항상 큰따옴표로 인용해 SQL에 넣습니다(`quote_ident`와 같은 방식). 제어 문자가 든 이름과 63바이트가 넘는 이름은 거부합니다.
- 백업 `pg.roles`에는 역할 이름, OID, 바꾼 속성, 변경 전·후 값을 기록합니다. 변경하기 전에 먼저 기록하므로, 중간에 실패해도 자동 복구가 되돌릴 수 있습니다.
- 롤백은 같은 클러스터(`system_identifier`)의 현재 primary에서 합니다. hostname은 달라도 됩니다. 다음 경우에는 롤백을 거부합니다(종료 코드 3).
  - 역할이 지워졌다 다시 만들어져 OID가 다른 경우
  - 역할이 없는 경우
  - 적용 뒤 값이 바뀐 경우
- `--role`은 반복해서 지정할 수 있습니다. 잘못 지정하면 `reason_code: invalid_request`, 종료 코드 2입니다.
- 기준값이 없으면 `reason_code: baseline_missing`, 종료 코드 2입니다.

### D-02

```bash
sudo ALBATROSS_CCE_BASELINE='{"D-02":{"allowed_roles":["postgres","replicator","app"]}}' \
  bash fix/D-02-fix.sh --apply --accept-access-impact --role old_batch
```

- 대상은 로그인 가능한 역할 중 `allowed_roles`에 없고 보호 역할도 아닌 역할입니다. `--role`을 주면 그중 일부로 좁힙니다. 대상 밖의 역할(허용·보호·로그인 불가·없는 역할)을 `--role`로 주면 거부합니다.
- `ALTER ROLE ... NOLOGIN`으로 잠그기만 합니다. DROP과 세션 종료(`pg_terminate_backend`)는 하지 않습니다. **잠가도 이미 연결된 세션은 끊기지 않습니다.** 미리보기에 역할별 현재 접속 세션 수를 보여 줍니다.
- **현재 접속 세션이 1개 이상인 역할은 `--role`로 이름을 직접 지정해야만 잠급니다.** 지정하지 않으면 계획에서 `in_use`로 분류합니다. 미리보기에는 "[수동] <역할>: 현재 접속 세션 N개. 사용 중인 계정이라 --role <역할> 로 직접 지정해야 잠급니다."가 나옵니다. 이런 역할이 남으면 결과는 `incomplete`(`manual_action_required`)입니다. 기준값 실수로 사용 중인 앱 계정(`albatross_app`)이 잠기는 일을 막기 위한 안전장치입니다.
- 세션 수는 primary의 `pg_stat_activity` 기준입니다. standby에 붙은 읽기 전용 접속은 세지 않습니다. 세션이 0개로 보여도 standby에서 그 역할을 쓰는 앱이 있을 수 있으니, 잠그기 전에 standby 접속도 확인하세요. 잠금은 복제되므로 standby의 새 접속도 막힙니다.
- check는 보호 역할을 따로 빼지 않습니다. 그래서 보호 역할이 `allowed_roles`에 없거나 `--role`로 일부만 잠그면 재점검이 미충족으로 남습니다. 이 경우 적용한 잠금은 유지하고 `incomplete`로 끝냅니다(`FIX_KEEP_PARTIAL=1`). 그렇지 않으면 재점검 실패로 잠금이 자동 롤백되어 `--role`을 쓸 수 없습니다.

### D-03

```bash
sudo ALBATROSS_CCE_BASELINE='{"D-03":{"expiry_roles":["app_batch"],"max_password_days":90,"complexity":"passwordcheck"}}' \
  bash fix/D-03-fix.sh --apply --accept-access-impact
```

- 대상은 `expiry_roles`와 `--role`로 명시한 역할의 합집합입니다. 둘 다 없으면 아무것도 바꾸지 않고 종료 코드 2입니다. 없는 역할을 `--role`로 주면 거부합니다. `expiry_roles`에 있는 역할이 이 클러스터에 없으면 안내만 합니다.
- `VALID UNTIL`은 PostgreSQL 현재 시각에 `max_password_days`를 더한 값입니다. 다음 역할은 바꾸지 않습니다.
  - 이미 기간 안에 만료일이 있는 역할
  - 이미 만료된 역할: 만료일을 새로 걸면 막혀 있던 비밀번호 로그인이 다시 열리기 때문입니다.
  - 로그인할 수 없는 역할, 저장된 비밀번호가 없는 역할
- 보호 역할과 복잡도 정책(`passwordcheck`는 `shared_preload_libraries`와 재시작 필요, `external`은 pg_hba 수동 조치)은 안내만 합니다. 남은 조치가 있으면 적용분은 유지하고 `incomplete`, 종료 코드 1입니다.
- 원래 만료일이 없던(NULL) 역할은 롤백할 때 `VALID UNTIL 'infinity'`로 되돌립니다. `ALTER ROLE`로는 NULL로 되돌릴 수 없고, check는 두 값을 모두 "만료 없음"으로 봅니다.

### D-08

- 실행 중인 노드의 `password_encryption`을 `scram-sha-256`으로 바꿉니다. primary와 standby 모두에서 실행합니다.
- SCRAM이 아닌 저장 비밀번호는 바꾸지 않습니다. 해당 역할 이름과 재설정 방법만 안내합니다. 비밀번호는 primary에서 psql의 `\password <역할>`로 재설정합니다. `ALTER ROLE ... PASSWORD '평문'`은 로그에 남을 수 있습니다.

### D-14

- 경로는 check와 같은 쿼리로 조회합니다(`config_file`, `hba_file`, `ident_file`, `pg_file_settings`의 포함 파일, `data_directory`, `log_directory`, `logging_collector`). 경로는 하드코딩하지 않습니다. `.psql_history`는 postgres 운영체제 계정의 홈 디렉터리에서 찾습니다.
- 권한 비트만 줄이고(`chmod`, 현재 권한 AND 기준) 소유자는 바꾸지 않습니다.
  - 설정 파일과 로그 파일: `0640`
  - `.psql_history`: `0600`
  - `data_directory`: `0700`
- 다음은 건드리지 않고 수동 조치로 남깁니다. 이때 결과는 `outcome: incomplete`, `reason_code: manual_action_required`, 종료 코드 1입니다.
  - 소유자가 root나 postgres가 아닌 파일
  - 심볼릭 링크, 상위 경로에 링크가 있는 경로
  - 하드링크가 여러 개인 파일
  - data_directory 밖으로 나가는 설정·로그 경로(`..`나 링크로 나가는 경우 포함)
- `.psql_history`는 홈 디렉터리에 있는 파일이라 data_directory 조건을 적용하지 않습니다. 다만 링크와 하드링크, 소유자 조건은 똑같이 적용합니다. Patroni 환경에서는 설정 파일이 모두 data_directory 안에 있습니다. Ubuntu 기본 패키지처럼 설정 파일이 `/etc/postgresql/...`에 있는 서버에서는 그 파일들이 수동 조치 대상이 됩니다.
- 파일 권한은 노드마다 다르므로 primary와 standby 모두에서 동의 없이 실행합니다. `patroni.yml`은 대상이 아닙니다.
- **Patroni 주의:** Patroni는 재시작할 때 `postgresql.conf`와 `pg_hba.conf`를 다시 만들어 권한이 바뀔 수 있습니다. 재시작 뒤에 다시 점검합니다. 파일이 새로 만들어지면 inode가 달라져 이전 백업으로는 롤백할 수 없습니다.
- 백업은 `fix_state.py`의 metadata 백업에 `mode` 종류를 더해 씁니다. `mode`는 장치, inode, 소유자, 권한, xattr만 기록하고 파일 내용은 비교하지 않습니다. 기존 `metadata`는 일반 파일의 내용 해시도 비교하기 때문에, 계속 기록되는 로그 파일은 적용과 롤백이 항상 거부됩니다. 롤백은 백업한 노드(hostname, machine-id)에서만 할 수 있습니다.

### D-26

```bash
sudo ALBATROSS_CCE_BASELINE='{"D-26":{"required_settings":{"log_connections":"on","log_disconnections":"on","log_statement":"ddl"}}}' \
  bash fix/D-26-fix.sh --dry-run
```

- 처리 방식은 `pg_settings.context`로 정합니다.
  - `sighup`, `superuser`, `user`, `backend`, `superuser-backend`: 이 노드에 `ALTER SYSTEM`과 reload로 적용합니다. `backend`류(`log_connections`, `log_disconnections`)는 reload 뒤 새 접속부터 적용됩니다.
  - `postmaster`(`logging_collector` 등)와 `internal`: 바꾸지 않습니다. 결과의 `message`에 `[재시작 필요] pending_restart: 이름=값`, DCS 반영 명령, `patronictl restart <클러스터 이름> --pending` 예시를 남깁니다. 재점검이 미충족이면 `outcome: incomplete`입니다.
  - `pg_settings`에 없는 설정(확장 미적재 등): 수동 조치로 남깁니다.
- 적용할 값은 기준값 문자열을 그대로 씁니다. 예를 들어 `log_line_prefix`의 끝 공백도 유지합니다. JSON 불리언은 `on`/`off`, 숫자는 문자열로 바꿉니다. 빈 값과 제어 문자가 든 값은 거부합니다.
- 현재 값과 기준값을 비교하는 방식은 설정 종류에 따라 다릅니다.
  - 숫자 설정(`integer`, `real`): `pg_settings.setting`(단위 없는 원래 값)과 `unit`으로 비교합니다. 기준값을 PostgreSQL 단위 규칙(`us`, `ms`, `s`, `min`, `h`, `d`, `B`, `kB`, `MB`, `GB`, `TB`)으로 기본 단위로 바꿔 비교하므로 `60s`와 `1min`은 같은 값입니다. 적용 후 확인도 같은 방식이라, 표기가 달라도 자동 롤백되지 않습니다. 설정에 맞지 않는 단위(예: 시간 설정에 `10MB`)는 거부합니다.
  - 불리언: `on`/`true`/`yes`/`1`과 `off`/`false`/`no`/`0`을 같은 값으로 봅니다.
  - 그 밖의 설정: check와 같이 앞뒤 공백을 지우고 소문자로 바꿔 비교합니다.
- check(`check/D-26.sh`)는 SHOW 표시값을 문자열로 비교합니다. 그래서 기준값을 `60s`로 적으면 PostgreSQL이 `1min`으로 표시해 점검이 미충족으로 남습니다. 이런 경우 미리보기와 결과 `message`에 `[주의]`를 남깁니다. 기준값은 PostgreSQL 표시 형식(예: `1min`, `10MB`, `on`)으로 적습니다.
- 점검은 `logging_collector=on`을 항상 요구합니다. 기준값에 이 설정이 없으면 스크립트가 따로 정하지 않고 안내만 합니다.
- **logging_collector를 켜기 전 주의:** 지금 Telegraf는 PostgreSQL 로그를 journald에서 읽어 Loki로 보냅니다. albatross-mgmt `ansible/deployment/templates/telegraf.conf.j2`의 `inputs.execd`가 `journalctl`로 `telegraf_log_units`의 유닛 로그를 읽습니다. `logging_collector=on`이 되면 PostgreSQL 로그가 journald 대신 `log_directory`의 파일로 가서 Loki에서 PostgreSQL 로그가 끊깁니다. 켜기 전에 Telegraf 수집 경로를 먼저 바꿔야 합니다(예: 로그 파일을 `inputs.tail`로 읽기). 재시작 안내 메시지에도 이 주의를 출력합니다.

- 기준값 `required_settings`에 명시한 값만 바꿉니다. 스크립트가 기본값을 따로 정하지 않습니다.
- `--accept-access-impact`는 다음 두 경우에만 필요합니다. `log_statement`를 `ddl`·`mod`·`all`로 바꿀 때(`mod`는 `ddl`을 포함합니다), 그리고 `log_min_duration_statement`를 `-1`이 아닌 값으로 바꿀 때입니다. 앞의 경우는 `ALTER ROLE ... PASSWORD` 같은 문장이, 뒤의 경우는 기준 시간을 넘긴 실행 문장 전체가 비밀번호째 PostgreSQL 로그와 Loki에 남을 수 있습니다. 로그 양이 늘어 디스크가 찰 수도 있습니다.
- 동의가 조건부이므로 `--describe`의 `consent_flag`는 `null`(`requires_consent: false`)입니다. 조건과 위험은 `impact`에 적습니다. 계획 단계에서 해당 변경이 있으면 `require_consent()`를 호출합니다. 미리보기 결과는 `consent_required: true`, `consent_flag: "--accept-access-impact"`를 담습니다. `--apply`에 동의가 없으면 아무것도 바꾸지 않고 같은 두 필드와 함께 `reason_code: consent_required`, 종료 코드 2로 거부합니다. 콘솔은 미리보기에서 이 필드를 보고 운영자 동의를 받은 뒤 `consent_flag`를 붙여 적용합니다.

### 수동 안내 항목 (D-01, D-04, D-06, D-10, D-11, D-20, D-25)

```bash
bash fix/D-10-fix.sh --describe    # 조치·복구 명령, 입력값, 영향
```

- `FIX_GUIDE_ONLY=1`인 스크립트입니다. 정보는 `--describe`로만 줍니다.
  - `--apply`, `--dry-run`, `--rollback`은 DB에 접속하지 않고 바로 종료합니다(`outcome: rejected`, `reason_code: manual_action_required`, 종료 코드 2).
  - 권한 확인보다 먼저 끝나므로 sudo도 필요 없습니다.
- `--describe` 결과에는 `command_template`과 `rollback_command`가 인자 배열로 들어 있습니다. 특성·OS·상황별로 다른 명령은 `platform_commands`에 나눠 넣었습니다. 자리표시자(`<이름>`)는 모두 `inputs`에 정의되어 있습니다.
- 명령 형식은 두 가지로 고정했습니다.
  - DB 명령: `sudo runuser -u postgres -- psql -h /var/run/postgresql [-d <database>] -c "..."`
  - Patroni 명령: `sudo /opt/albatross-patroni/bin/patronictl -c /etc/albatross/db-ha/patroni.yml ...`
- 비밀번호는 명령 인자에 넣지 않습니다. psql의 `\password <역할>`로 입력받습니다.

| 항목 | 조치 명령 | 복구 명령 | 주의 |
|---|---|---|---|
| D-01 | primary에서 한 번만 `\password postgres`(standby는 읽기 전용이라 실패). trust 규칙은 `patronictl edit-config`의 `postgresql.pg_hba`에서 제거. Patroni 설정의 superuser 비밀번호도 맞춘 뒤 `patronictl reload` | 비밀번호를 새로 다시 설정. pg_hba는 `edit-config --replace <saved-config>` | `postgres`를 NOLOGIN으로 바꾸면 Patroni가 멈춥니다. 비밀번호가 Patroni 설정과 다르면 pg_rewind와 노드 복구가 실패합니다. |
| D-04 | `ALTER ROLE <role> NOSUPERUSER` / `NOCREATEROLE` / `NOCREATEDB` / `NOREPLICATION` / `NOBYPASSRLS` | 같은 특성을 다시 부여 | `postgres`, `albatross_replicator`는 대상이 아닙니다. |
| D-06 | `CREATE ROLE <person> LOGIN`, `\password <person>`, `GRANT <shared-role> TO <person>` | `REVOKE`, `ALTER ROLE ... PASSWORD NULL`, `DROP ROLE` | `albatross_app`은 서비스 계정이라 공용 계정으로 보지 않습니다. |
| D-10 | `patronictl edit-config <cluster>`로 허용 CIDR 밖 규칙 수정 | `edit-config <cluster> --replace <saved-config>` | `listen_addresses`는 Patroni 기동 인자라 `ALTER SYSTEM`이 통하지 않습니다. 앱 서버나 복제 대역을 빼면 서비스와 복제가 끊깁니다. |
| D-11 | `REVOKE SELECT ON pg_catalog.<table> FROM <role>` (DB마다) | `GRANT SELECT ...` | 앱이나 모니터링 도구가 깨질 수 있습니다. 영향을 확인한 뒤 실행하세요. |
| D-20 | `ALTER <object-type> <object> OWNER TO <owner>` 또는 `REASSIGN OWNED BY <role> TO <owner>` | 저장한 목록의 객체마다 `ALTER ... OWNER TO <role>` | 되돌리기 어렵고 앱 마이그레이션에 영향이 있습니다. 반대 방향 REASSIGN은 다른 객체까지 옮기므로 쓰지 않습니다. |
| D-25 | Ubuntu `apt-get install --only-upgrade postgresql-16 postgresql-client-16`, AL2023 `dnf upgrade postgresql16 postgresql16-server`. 순서는 standby부터 → `patronictl switchover` → 남은 노드 | 이전 버전으로 다운그레이드, 반대 방향 switchover | 노드를 재시작할 때(`patronictl restart <cluster> <member>`) 접속이 잠시 끊깁니다. 스크립트는 재시작하지 않습니다. AL2023에서 새 마이너 버전이 안 보이면 `dnf check-release-update`로 확인한 뒤 `dnf upgrade --releasever=latest`로 올립니다. 저장소에 이전 버전이 없으면 다운그레이드 롤백이 안 될 수 있으니, 업데이트 전에 현재 패키지 파일을 보관하세요(apt: `/var/cache/apt/archives`, dnf: `dnf download`). |

`edit-config`로 pg_hba를 DCS에 넣으면 그 목록이 모든 노드의 pg_hba.conf 전체를 대체합니다. 배포가 pg_hba를 `bootstrap.pg_hba`로 처음 한 번만 만들었기 때문입니다. 그래서 다음 순서로 진행합니다.

1. `show-config` 출력을 저장합니다.
2. `pg_hba_file_rules`의 현재 규칙을 빠짐없이 옮깁니다.
3. 고칠 줄만 바꿉니다.

### standby에서 ALTER SYSTEM이 되는지 확인하는 방법

`tests/integration/run_d08_integration.sh`가 docker 컨테이너에서 자동으로 확인합니다. 실제 Patroni 클러스터에서는 운영자가 standby에서 아래를 실행해 확인할 수 있습니다.

```bash
sudo runuser -u postgres -- psql -h /var/run/postgresql -XAt -c 'SELECT pg_is_in_recovery()'   # t
sudo bash fix/D-08-fix.sh --apply
sudo runuser -u postgres -- psql -h /var/run/postgresql -XAt -c 'SHOW password_encryption'      # scram-sha-256
sudo runuser -u postgres -- psql -h /var/run/postgresql -XAt \
  -c "SELECT sourcefile, setting FROM pg_file_settings WHERE name = 'password_encryption'"     # postgresql.auto.conf
# primary에서 SHOW password_encryption 값이 그대로면 복제되지 않은 것이다.
sudo bash fix/D-08-fix.sh --rollback --backup-id <백업-ID>
```

### 테스트

```bash
python3 -m unittest discover -s tests -v        # DB 접속 없음. Python 3.6, 3.9, 3.12
bash tests/integration/run_d08_integration.sh   # docker, postgres:16 이미지 필요
bash tests/integration/run_d26_integration.sh
bash tests/integration/run_d14_integration.sh
bash tests/integration/run_d02_integration.sh
bash tests/integration/run_d03_integration.sh
```

이 관리 VM은 docker가 `/usr/local/bin`에 있습니다. `sudo`로 실행하면 `secure_path`에 이 경로가 없어 docker를 찾지 못합니다. 통합 테스트를 `sudo`로 실행할 때는 현재 PATH를 넘깁니다.

```bash
sudo env "PATH=$PATH" bash tests/integration/run_d08_integration.sh
sudo env "PATH=$PATH" bash tests/integration/run_d26_integration.sh
sudo env "PATH=$PATH" bash tests/integration/run_d14_integration.sh
sudo env "PATH=$PATH" bash tests/integration/run_d02_integration.sh
sudo env "PATH=$PATH" bash tests/integration/run_d03_integration.sh
```

- `tests/test_check_observations.py`: 12개 check에서 다음을 확인합니다. 가짜 응답을 쓰고 D-14만 임시 파일을 씁니다.
  - `observations`의 형식, 30개·200자 제한, 생략 표시, 정렬 순서
  - `verdict_reason`과 `decisive`의 일치, `unknown`일 때 기준값 안내
  - 비밀값 미포함, 공통 보조 코드가 12개 파일에서 같은지
- `tests/test_fix_snippet.py`: 같은 가짜 응답으로 12개 check의 `fix_snippet`을 확인합니다.
  - 형식, 20줄·200자 제한, 생략 표시와 꼬리 줄 유지
  - 양호 시 조각 없음, D-08·D-11·D-20 수동 확인 시 주석만 제공, 기준값 누락 시 JSON 예시 확인
  - 비밀값 미포함, 보호 대상은 `주의!`만, 식별자 인용
  - 조각 생성이 실패해도 기존 네 필드와 종료 코드가 같은지
- `tests/test_fix_describe.py`: `--describe` 계약, 권한 없는 실행 거부, 스크립트 구문, `require_consent()`의 결과 필드(`consent_required`, `consent_flag`)를 확인합니다.
- `tests/test_fix_pg.py`: 가짜 PostgreSQL로 백업 기록, RESET 판단, 노드·클러스터 검증, 적용 후 변경 감지를 확인합니다. D-26의 설정 계획(기준값, context 분류, 값 정규화, 동의 판단)도 확인합니다.
- `tests/test_fix_files.py`: 임시 디렉터리의 실제 파일로 D-14 계획(권한 마스크, 소유자, 링크, 하드링크, data_directory 밖 경로, 로그 디렉터리)과 `mode` 백업·복구를 확인합니다.
- `tests/test_fix_pg.py`의 `PlanLockTest`, `PlanExpiryTest`, `RoleRecordTest`: D-02·D-03 대상 계산, 보호 역할, `--role` 처리, 역할 기록과 OID·값 검증, 롤백을 확인합니다.
- `tests/test_fix_describe.py`의 `RolePlanTest`: 가짜 `pgstate`로 D-02·D-03 `fix_plan`의 bash 처리(standby 건너뛰기, `--role` 전달, 오류 코드)를 확인합니다.
- `tests/test_fix_describe.py`의 `GuideOnlyTest`: 수동 안내 7개가 실행 요청에 DB 접속 없이 종료 코드 2를 반환하는지, DB·patronictl 명령 형식, 명령 인자에 비밀 값이 없는지, 항목별 경고를 확인합니다. DB에 접속하지 않으므로 통합 테스트는 없습니다.
- `tests/test_fix_describe.py`의 `D14PlanTest`: 가짜 `pgstate`로 D-14 `fix_plan`의 bash 처리를 확인합니다.
- `tests/test_fix_describe.py`의 `D26PlanTest`: 가짜 `pgstate`로 D-26 `fix_plan`의 bash 처리를 확인합니다. 계획 줄 해석, 조건부 동의, 재시작 안내, 기준값 없음 처리가 대상입니다.
- `tests/integration/`: primary와 streaming standby 컨테이너(Patroni 없음)에서 실제 fix와 check를 실행합니다.
  - `run_d08_integration.sh`: 미리보기, 노드별 적용, 다른 노드 롤백 거부, 롤백을 확인합니다.
  - `run_d26_integration.sh`: 기준값 없음 거부, `log_statement` 동의 거부와 허용, 재시작이 필요한 설정 처리, 노드별 적용, 롤백을 확인합니다.
  - `run_d02_integration.sh`: standby 건너뛰기, 동의 없음 거부, 미리보기(대상·보호 목록, 세션 수), 대상 밖 `--role` 거부, 세션 있는 역할(`albatross_app`, `stale1`)의 일괄 적용 제외, `--role`로 직접 지정한 경우에만 잠금과 세션 유지, standby 복제, 롤백, 전체 적용 양호, OID가 바뀐 역할의 롤백 거부를 확인합니다.
  - `run_d03_integration.sh`: 기준값 없음·대상 명시 없음 거부, standby 건너뛰기, 동의 없음·없는 역할 거부, 미리보기, 대상에만 만료일 적용(기간 안·만료·보호·비밀번호 없음 제외), `--role` 추가와 롤백, OID가 바뀐 역할의 롤백 거부를 확인합니다.
  - `run_d14_integration.sh`: 미리보기 무변경, 권한 축소, 소유자가 다른 파일·심볼릭 링크·하드링크 건너뛰기, 로그가 더 기록된 뒤의 롤백, 정리 후 양호 판정을 확인합니다.

### 후속 작업

이 저장소 밖에서 할 일입니다. albatross-mgmt는 이 작업에서 수정하지 않았습니다.

1. **기준값 예시를 실제 배포 계정으로 맞추기**: albatross-mgmt의 `deploy/cce-baseline.policy.example.json`입니다. 실제 계정은 `postgres`, `albatross_replicator`, `albatross_app`입니다([실제 배포 계정](#실제-배포-계정)). 배포 템플릿에는 `rewind_user`가 없습니다.
   - D-02 `allowed_roles`: 지금 `["postgres", "replicator", "rewind_user", "app"]`입니다. `albatross_app`이 빠지면 앱 계정이 잠금 대상이 되므로 반드시 넣습니다.
   - D-03: 새 키 `expiry_roles`를 추가합니다(`"D-03": {"expiry_roles": [...]}`).
   - D-04 `allowed.replication`: `replicator`를 `albatross_replicator`로 바꿉니다.
   - D-06 `account_owners`: `replicator`, `rewind_user`, `app`을 실제 이름(`albatross_replicator`, `albatross_app`)으로 바꿉니다.
   - D-20 `allowed_owners`: 앱 DB 객체를 `albatross_app`이 소유하는 구조이므로, 이 소유를 허용할지 정해 넣습니다.
   - D-25 `minimum_version_num`: postgresql.org 보안 공지가 나올 때마다 갱신합니다.
2. **조치 결과 JSON 연동**: albatross-mgmt는 아직 `fix/*-fix.sh`의 결과 JSON을 읽지 않고, 점검을 다시 실행해 판정합니다. 연동할 때는 다음을 조치 완료로 표시하지 않도록 합니다.
   - `reason_code: standby_skipped`
   - `outcome: incomplete`
   - 수동 안내 항목의 `manual_action_required`
3. **`cce_remediation_requirements.json`의 D-10 허용 방식 정리**: 지금은 `postgresql_setting`과 `managed_block`을 허용하지만, Patroni 환경에서는 둘 다 쓸 수 없습니다. 수동 항목(`manual_only`)으로 바꿀지 검토합니다.
4. **pg_hba 관리 위치 정하기**: 지금 배포는 pg_hba를 `bootstrap.pg_hba`로 처음 한 번만 만듭니다. D-01·D-10 안내처럼 `patronictl edit-config`로 `postgresql.pg_hba`를 넣으면, 그 목록이 모든 노드의 pg_hba.conf 전체를 대체합니다. 배포 템플릿이 처음부터 DCS나 `postgresql.pg_hba`로 관리하게 바꿀지 정합니다.
5. **콘솔·노드 비교 연동**: albatross-mgmt 저장소는 이 작업 범위 밖입니다. 콘솔이 전체 상세 화면과 노드 비교를 사용하려면 이 저장소의 `check/run_all.py` schema 2 보고서를 소비하도록 연결하고, HTML·Excel 내보내기에도 같은 데이터를 사용한 뒤 고정한 CCE-DBMS 커밋을 갱신해야 합니다. 항목별 `check/D-XX.sh` 직접 실행은 기존 schema 1 계약을 유지합니다.
