# 통합 테스트 전용 이미지. 운영 서버에는 쓰지 않는다.
FROM postgres:16
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && ln -sf /usr/lib/postgresql/16/bin/psql /usr/bin/psql \
 && mkdir -p /run/lock
# 컨테이너에는 systemd가 없다. check·fix 스크립트의 가동 유닛 확인에만 응답하는 가짜 systemctl.
COPY fake-systemctl /usr/bin/systemctl
COPY initdb-md5.sh /docker-entrypoint-initdb.d/10-md5.sh
RUN chmod 0755 /usr/bin/systemctl
