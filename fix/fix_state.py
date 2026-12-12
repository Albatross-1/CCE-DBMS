"""Durable state and JSON validation for the CCE-DBMS fix entry points.

CCE-UNIX fix/fix_state.py(contract_version 2)에서 PostgreSQL 항목에 필요한 부분만 옮겼다.
파일 백업 기록은 manifest.json의 "files"에, PostgreSQL 상태 기록은 fix_pg.py가 "pg"에 둔다.
Python 3.6 이상에서 동작한다.
"""
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


def save(root, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=str(root), delete=False) as output:
        name = output.name
        json.dump(data, output, ensure_ascii=False)
        output.flush()
        os.fsync(output.fileno())
    os.replace(name, str(root / "manifest.json"))


def load(root, code):
    data = json.loads((root / "manifest.json").read_text())
    if data.get("contract_version") != 2 or data.get("code") != code:
        raise ValueError("백업의 계약 버전 또는 항목이 다릅니다.")
    return data


def fingerprint(path, metadata_only=False, ignore_content=False):
    """[dev, ino, uid, gid, mode, 내용 해시, xattr]. ignore_content면 내용 해시 자리에 None을 둔다.

    ignore_content는 권한만 바꾸는 mode 백업용이다. 계속 기록되는 로그 파일도 롤백할 수 있게 한다.
    """
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if path.parent.resolve() != path.parent:
        raise ValueError("일반 상위 디렉터리가 필요합니다: {}".format(path))
    if metadata_only and stat.S_ISDIR(info.st_mode):
        return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode),
                None, {key: os.getxattr(str(path), key).hex() for key in os.listxattr(str(path))}]
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("일반 단일 링크 파일이 필요합니다: {}".format(path))
    if ignore_content:
        return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode),
                None, {key: os.getxattr(str(path), key).hex() for key in os.listxattr(str(path))}]
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode),
            digest.hexdigest(), {key: os.getxattr(str(path), key).hex() for key in os.listxattr(str(path))}]


def entry_fingerprint(path, entry):
    return fingerprint(path, entry["metadata_only"], entry.get("ignore_content", False))


def private(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or path.resolve() != path:
        raise ValueError("root 전용 백업 디렉터리가 필요합니다: {}".format(path))


def checked_result(code, rc, raw):
    value = json.loads(raw)
    if (value.get("schema_version") != 1 or value.get("code") != code
            or (rc, value.get("status")) not in {(0, "pass"), (1, "fail"), (2, "fail"), (2, "unknown")}):
        raise ValueError("점검 JSON과 종료 코드가 일치하지 않습니다.")
    value["assessment"] = ("not_applicable" if value.get("reason_code") == "not_applicable" else "manual") if rc == 2 else "automatic"
    if rc == 2:
        value["status"] = "unknown"
    return value


def restore(root, records):
    for entry in reversed(records):
        path = Path(entry["path"])
        before = entry["before"]
        current = entry_fingerprint(path, entry)
        if before is None:
            if current is not None:
                path.unlink()
        elif entry["metadata_only"]:
            if current is None or current[:2] != before[:2] or current[5] != before[5]:
                raise ValueError("백업 후 대상 파일이 바뀌었습니다: {}".format(path))
            fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                if [info.st_dev, info.st_ino] != before[:2]:
                    raise ValueError("복구 대상이 바뀌었습니다: {}".format(path))
                if current[2:4] != before[2:4]:
                    os.fchown(fd, *before[2:4])
                os.fchmod(fd, before[4])
                for key in set(os.listxattr(fd)) - before[6].keys():
                    os.removexattr(fd, key)
                for key, value in before[6].items():
                    if current[6].get(key) != value:
                        os.setxattr(fd, key, bytes.fromhex(value))
            finally:
                os.close(fd)
        elif current is None or current[2:] != before[2:]:
            source = root / entry["payload"]
            if entry_fingerprint(source, entry)[2:] != before[2:]:
                raise ValueError("백업 사본이 바뀌었습니다: {}".format(source.name))
            with tempfile.TemporaryDirectory(dir=str(path.parent), prefix=".cce-restore-") as directory:
                staged = Path(directory) / "original"
                subprocess.run(["cp", "-a", "--", str(source), str(staged)], check=True)
                os.replace(str(staged), str(path))


def describe(code, title, script, raw):
    metadata = json.loads(raw)
    consent = metadata["consent_flag"]
    command = ["sudo", "fix/" + script, "--apply"]
    if consent:
        command.append(consent)
    for item in metadata["inputs"]:
        if item["required"]:
            command.extend(["--" + item["name"], "<{}>".format(item["name"])])
    result = {
        "schema_version": 1,
        "contract_version": 2,
        "code": code,
        "title": title,
    }
    result.update(metadata)
    result.update({
        "requires_consent": consent is not None,
        "command_template": metadata.get("command_template", command),
        "rollback_command": metadata.get(
            "rollback_command", command[:2] + ["--rollback", "--backup-id", "<backup_id>"]
        ),
    })
    return result


def report(args, stdin):
    code, title, operation, outcome, reason, backup_id, changed, rollback, scope, consent_required, consent_flag = args
    if consent_required not in {"true", "false"}:
        raise ValueError("consent_required는 true 또는 false여야 합니다.")
    consent_required = consent_required == "true"
    before, after, message, *plan = stdin.split("\0")[:-1]
    before = json.loads(before) if before else None
    after = json.loads(after) if after else None
    observed = after or before or {}
    return {
        "schema_version": 1, "contract_version": 2, "code": code, "scope": scope, "title": title,
        "operation": operation, "outcome": outcome, "reason_code": reason,
        "status": observed.get("status", "unknown"), "assessment": observed.get("assessment", "error"),
        "backup_id": backup_id or None, "changed": changed == "true", "rollback": rollback,
        "before": before, "after": after, "plan": plan, "message": message,
        "evidence": message, "evidence_items": observed.get("evidence_items", []),
        # contract_version 2에 더한 필드. 이번 계획에 동의가 필요하면 true와 지정할 옵션을 준다.
        "consent_required": consent_required, "consent_flag": consent_flag if consent_required else None,
    }


def main():
    action, *args = sys.argv[1:]
    if action == "describe":
        print(json.dumps(describe(*args), ensure_ascii=False))
        return
    if action == "check":
        print(json.dumps(checked_result(args[0], int(args[1]), sys.stdin.read()), ensure_ascii=False))
        return
    if action == "status":
        print(json.load(sys.stdin)["status"])
        return
    if action == "report":
        print(json.dumps(report(args, sys.stdin.read()), ensure_ascii=False))
        return
    root, code = Path(args[0]), args[1]
    private(root)
    if action == "init":
        save(root, {"contract_version": 2, "code": code, "state": "pending", "files": []})
        return
    data = load(root, code)
    records = data["files"]
    if action == "backup":
        _, _, filename, payload, kind = args
        path = Path(filename)
        if not path.is_absolute() or path.parent.resolve() != path.parent:
            raise ValueError("검증할 수 없는 백업 경로: {}".format(path))
        if any(entry["path"] == filename for entry in records):
            raise ValueError("중복 백업 경로: {}".format(path))
        if kind not in {"file", "metadata", "mode"}:
            raise ValueError("지원하지 않는 백업 종류입니다: {}".format(kind))
        # mode: 소유자·권한·xattr만 기록하고 내용은 비교하지 않는다(D-14 권한 축소).
        entry = {"path": filename, "payload": payload, "metadata_only": kind in {"metadata", "mode"},
                 "ignore_content": kind == "mode"}
        before = entry_fingerprint(path, entry)
        entry["before"] = before
        if before is not None and kind == "file":
            subprocess.run(["cp", "-a", "--", str(path), str(root / payload)], check=True)
            if entry_fingerprint(root / payload, entry)[2:] != before[2:] or entry_fingerprint(path, entry) != before:
                raise ValueError("백업 중 파일이 바뀌었습니다: {}".format(path))
        records.append(entry)
        save(root, data)
    elif action == "metadata":
        _, _, filename, uid, mode = args
        entry, = (item for item in records if item["path"] == filename and item["metadata_only"])
        path = Path(filename)
        before = entry["before"]
        if before is None or entry_fingerprint(path, entry) != before:
            raise ValueError("백업 이후 대상 파일이 바뀌었습니다: {}".format(path))
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if [info.st_dev, info.st_ino] != before[:2]:
                raise ValueError("변경 대상이 바뀌었습니다: {}".format(path))
            if info.st_uid != int(uid):
                os.fchown(fd, int(uid), -1)
            os.fchmod(fd, int(mode, 8) & before[4])
        finally:
            os.close(fd)
    elif action == "seal":
        for entry in records:
            entry["after"] = entry_fingerprint(Path(entry["path"]), entry)
        data["state"] = "applied"
        save(root, data)
    elif action in {"validate", "restore"}:
        if action == "validate" or args[2] == "explicit":
            if data["state"] != "applied":
                raise ValueError("적용이 완료된 백업만 복구할 수 있습니다.")
            for entry in records:
                if entry_fingerprint(Path(entry["path"]), entry) != entry["after"]:
                    raise ValueError("적용 이후 파일이 바뀌었습니다: {}".format(entry["path"]))
        if action == "restore":
            restore(root, records)
            data["state"] = "restoring"
            save(root, data)
    elif action == "restored":
        data["state"] = "restored"
        save(root, data)
    else:
        raise ValueError("지원하지 않는 백업 작업입니다.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, subprocess.CalledProcessError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(3)
