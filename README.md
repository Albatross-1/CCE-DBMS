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
| D-01 | 수동 안내(guide_only) | - | - | 예정 |
| D-02 | 자동: 허용 목록 밖 로그인 역할을 NOLOGIN | `--accept-access-impact` | primary | 예정 |
| D-03 | 자동: 명시한 역할에만 VALID UNTIL | `--accept-access-impact` | primary | 예정 |
| D-04 | 수동 안내(manual_only) | - | - | 예정 |
| D-06 | 수동 안내(manual_only) | - | - | 예정 |
| D-08 | 자동: `password_encryption=scram-sha-256` | 없음 | 노드마다 | **구현** |
| D-10 | 수동 안내(guide_only) | - | - | 예정 |
| D-11 | 수동 안내(manual_only) | - | - | 예정 |
| D-14 | 자동: 주요 파일 권한 비트 축소 | 없음 | 노드마다 | 예정 |
| D-20 | 수동 안내(manual_only) | - | - | 예정 |
| D-25 | 수동 안내(manual_only) | - | - | 예정 |
| D-26 | 자동: 기준값 `required_settings` 중 reload 가능한 설정 | 조건부: `log_statement`를 `ddl`·`all`로 바꿀 때만 | 노드마다 | 예정 |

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

### D-08

- 실행 중인 노드의 `password_encryption`을 `scram-sha-256`으로 바꿉니다. primary와 standby 모두에서 실행합니다.
- SCRAM이 아닌 저장 비밀번호는 바꾸지 않습니다. 해당 역할 이름과 재설정 방법만 안내합니다. 비밀번호는 primary에서 psql의 `\password <역할>`로 재설정합니다. `ALTER ROLE ... PASSWORD '평문'`은 로그에 남을 수 있습니다.

### D-26 주의 (예정)

- 기준값 `required_settings`에 명시한 값만 바꿉니다. 스크립트가 기본값을 따로 정하지 않습니다.
- `log_statement`를 `ddl`이나 `all`로 바꿀 때만 `--accept-access-impact`가 필요합니다. `ALTER ROLE ... PASSWORD` 같은 문장이 비밀번호째 PostgreSQL 로그와 Loki에 남을 수 있습니다. 로그 양이 늘어 디스크가 찰 수도 있습니다.
- 동의가 조건부이므로 `--describe`의 `consent_flag`는 `null`(`requires_consent: false`)입니다. 조건과 위험은 `impact`에 적습니다. 계획 단계에서 해당 변경이 있으면 `require_consent()`를 호출합니다. 미리보기 결과는 `consent_required: true`, `consent_flag: "--accept-access-impact"`를 담습니다. `--apply`에 동의가 없으면 아무것도 바꾸지 않고 같은 두 필드와 함께 `reason_code: consent_required`, 종료 코드 2로 거부합니다. 콘솔은 미리보기에서 이 필드를 보고 운영자 동의를 받은 뒤 `consent_flag`를 붙여 적용합니다.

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
```

이 관리 VM은 docker가 `/usr/local/bin`에 있습니다. `sudo`로 실행하면 `secure_path`에 이 경로가 없어 docker를 찾지 못합니다. 통합 테스트를 `sudo`로 실행할 때는 현재 PATH를 넘깁니다.

```bash
sudo env "PATH=$PATH" bash tests/integration/run_d08_integration.sh
```

- `tests/test_fix_describe.py`: `--describe` 계약, 권한 없는 실행 거부, 스크립트 구문, `require_consent()`의 결과 필드(`consent_required`, `consent_flag`)를 확인합니다.
- `tests/test_fix_pg.py`: 가짜 PostgreSQL로 백업 기록, RESET 판단, 노드·클러스터 검증, 적용 후 변경 감지를 확인합니다.
- `tests/integration/`: primary와 streaming standby 컨테이너(Patroni 없음)에서 미리보기, 노드별 적용, 다른 노드 롤백 거부, 롤백을 확인합니다.

### 후속 작업

- D-03의 새 기준값 키 `"D-03": {"expiry_roles": [...]}`를 albatross-mgmt의 `deploy/cce-baseline.policy.example.json`에 추가해야 합니다. 그 저장소는 이 작업에서 수정하지 않습니다.
- albatross-mgmt는 아직 `fix/*-fix.sh`의 결과 JSON을 읽지 않습니다. 연동할 때는 `reason_code: standby_skipped`와 `incomplete`를 조치 완료로 표시하지 않도록 합니다.
