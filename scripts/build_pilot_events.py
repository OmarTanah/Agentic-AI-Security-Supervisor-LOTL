import hashlib
import json
import re
import sys
from pathlib import Path
from collections import Counter

ROOT_PATH = Path(__file__).resolve().parents[1]
if str(ROOT_PATH) not in sys.path:
    sys.path.insert(0, str(ROOT_PATH))

from src.layer1.normalizer import normalize
from src.layer1.process_context import ProcessTracker

CAPTURES = Path("/tmp/lotl-dataset/captures_v3")
AUDIT_RE = re.compile(r'type=(\w+) msg=audit\(([0-9.]+):(\d+)\):\s*(.*)$')
KV_RE = re.compile(r'(?<!\w)([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|(\S+))')
HOST = "lotl-lab"


def _decode_hex(value: str) -> str:
    try:
        raw = bytes.fromhex(value)
        return raw.replace(b"\x00", b" ").decode("utf-8", "replace")
    except (ValueError, TypeError):
        return value


def _decode_value(value: str | None) -> str:
    if not value:
        return ""
    if re.fullmatch(r"[0-9A-Fa-f]+", value) and len(value) % 2 == 0:
        try:
            return bytes.fromhex(value).replace(b"\x00", b" ").decode("utf-8", "replace")
        except ValueError:
            pass
    return value


def parse_kv(body: str) -> dict:
    values = {}
    for match in KV_RE.finditer(body):
        key, quoted, bare = match.groups()
        values[key] = quoted if quoted is not None else bare
    return values


def parse_capture(path: Path) -> dict:
    records = {}
    for line in path.read_text(errors="replace").splitlines():
        match = AUDIT_RE.match(line)
        if not match:
            continue
        record_type, sec, serial, body = match.groups()
        ts = float(sec)
        key = (HOST, serial)
        record = records.setdefault(key, {"host": HOST, "serial": serial, "ts": ts, "records": []})
        record["ts"] = min(record["ts"], ts)
        record["records"].append({"type": record_type, "ts": ts, "body": body, "kv": parse_kv(body), "line": line})

    for record in records.values():
        record["records"].sort(key=lambda r: r["ts"])
        for item in record["records"]:
            kv = item["kv"]
            if item["type"] == "SYSCALL":
                record["syscall"] = {
                    "pid": int(kv["pid"]) if kv.get("pid", "").isdigit() else None,
                    "ppid": int(kv["ppid"]) if kv.get("ppid", "").isdigit() else None,
                    "exe": _decode_value(kv.get("exe")),
                    "comm": _decode_value(kv.get("comm")),
                    "uid": _decode_value(kv.get("uid") or kv.get("AUID")),
                    "auid": _decode_value(kv.get("auid") or kv.get("AUID")),
                }
            elif item["type"] == "EXECVE":
                argc = int(kv["argc"]) if kv.get("argc", "").isdigit() else 0
                argv = {}
                for index in range(argc):
                    value = kv.get(f"a{index}")
                    if value is not None:
                        argv[str(index)] = _decode_value(value)
                record.setdefault("execves", []).append({"ts": item["ts"], "argv": argv})
            elif item["type"] == "PROCTITLE":
                raw = re.search(r"(?:^|\s)proctitle=(?:\"([^\"]*)\"|(\S+))", item["body"])
                proctitle = ""
                if raw:
                    value = raw.group(1) or raw.group(2)
                    proctitle = _decode_hex(value)
                record["proctitle"] = proctitle
    return records


def make_alert(record: dict, event_id: str, label: str, source_file: str, command: str | None = None) -> dict:
    syscall = record.get("syscall") or {}
    execves = record.get("execves") or []
    argv = execves[0]["argv"] if execves else {}
    audit_argv = dict(argv)
    audit_argv["argc"] = str(len(argv))
    alert_command = command or " ".join(audit_argv.get(str(i), "") for i in range(len(argv)))
    return {
        "id": event_id,
        "timestamp": record["ts"],
        "agent": {"name": HOST, "id": "pilot"},
        "data": {
            "srcuser": "1000",
            "command": alert_command,
            "audit": {
                "id": record["serial"],
                "pid": str(syscall["pid"] or 0),
                "ppid": str(syscall["ppid"] or 0),
                "exe": syscall.get("exe"),
                "comm": syscall.get("comm"),
                "uid": "1000",
                "auid": "1000",
                "execve": audit_argv,
            },
        },
        "rule": {"id": 1},
        "decoder": {"name": "pilot_builder"},
        "full_log": f"type=SYSCALL msg=audit({record['ts']}:{record['serial']}): pid={syscall.get('pid') or 0} ppid={syscall.get('ppid') or 0} uid=1000 auid=1000 exe={syscall.get('exe') or ''} comm={syscall.get('comm') or ''}",
        "_pilot_label": label,
        "_pilot_source_file": source_file,
    }


def round_number(source_file: str) -> int:
    match = re.search(r"_r(\d+)\.log$", source_file)
    return int(match.group(1)) if match else 0


def template_name(source_file: str) -> str:
    return re.sub(r"_r\d+\.log$", "", source_file)


def main() -> None:
    paths = sorted(CAPTURES.glob("*.log"), key=lambda p: p.name)
    if len(paths) != 410:
        raise RuntimeError(f"Expected 410 capture files, found {len(paths)}")

    manifest = []
    full_source_rows = []

    for path in paths:
        records = parse_capture(path)
        wrappers = []
        for record in records.values():
            execves = record.get("execves") or []
            proctitle = record.get("proctitle") or ""
            for execve in execves:
                argv_join = " ".join(execve["argv"].get(str(i), "") for i in sorted(execve["argv"], key=lambda k: int(k)))
                command = proctitle or argv_join
                if command.startswith("bash -c ") or command.startswith("/bin/bash -c "):
                    wrappers.append((execve["ts"], record, command))
                    break
        if not wrappers:
            raise RuntimeError(f"No bash -c wrapper in {path.name}")
        wrappers.sort(key=lambda x: x[0])
        _exec_ts, record, command = wrappers[0]
        ts = record["ts"]
        serial = record["serial"]
        label = "malicious" if path.name.startswith("lotl_") else "benign"
        event_id = hashlib.sha256(f"{path.name}:{serial}".encode()).hexdigest()[:16]
        row = {
            "ts": ts,
            "serial": serial,
            "label": label,
            "command": command,
            "source_file": path.name,
            "event_id": event_id,
        }
        manifest.append(row)

    manifest.sort(key=lambda r: (r["ts"], r["source_file"], r["serial"]))

    labels = Counter(r["label"] for r in manifest)
    templates = len({template_name(r["source_file"]) for r in manifest})

    selected = []

    benign_hard = [r for r in manifest if r["label"] == "benign" and r["source_file"].startswith("benign_hard_") and 4 <= round_number(r["source_file"]) <= 8]
    benign_hard.sort(key=lambda r: (round_number(r["source_file"]), r["source_file"], r["ts"]))
    selected.extend(benign_hard[:5])

    benign_other = [r for r in manifest if r["label"] == "benign" and r not in selected and 4 <= round_number(r["source_file"]) <= 8]
    benign_other.sort(key=lambda r: (r["source_file"], r["ts"]))
    selected.extend(benign_other[:10 - len(selected)])

    malicious = [r for r in manifest if r["label"] == "malicious" and 4 <= round_number(r["source_file"]) <= 8]
    malicious.sort(key=lambda r: r["source_file"])
    technique_seen = set()
    for row in malicious:
        match = re.search(r"lotl_(T\d+)", row["source_file"])
        technique = match.group(1) if match else "OTHER"
        if technique not in technique_seen:
            technique_seen.add(technique)
            selected.append(row)
        if len([r for r in selected if r["label"] == "malicious"]) == 10:
            break
    malicious_selected = [r for r in selected if r["label"] == "malicious"]
    if len(malicious_selected) < 10:
        existing = set(r["event_id"] for r in selected)
        for row in malicious:
            if row["event_id"] not in existing:
                selected.append(row)
                existing.add(row["event_id"])
            if len([r for r in selected if r["label"] == "malicious"]) == 10:
                break

    selected = sorted(selected, key=lambda r: (r["ts"], r["source_file"]))
    if len(selected) != 20:
        raise RuntimeError(f"Expected 20 selected rows, got {len(selected)}")
    if sum(r["label"] == "benign" for r in selected) != 10:
        raise RuntimeError("Expected 10 benign rows")
    if sum(r["label"] == "malicious" for r in selected) != 10:
        raise RuntimeError("Expected 10 malicious rows")

    full_events = []
    for row in selected:
        path = CAPTURES / row["source_file"]
        records = parse_capture(path)
        key = (HOST, row["serial"])
        target = records.get(key)
        if target is None:
            raise RuntimeError(f"Serial {row['serial']} missing in {path.name}")

        tracker = ProcessTracker()
        ordered = sorted(
            (item for record in records.values() for item in record["records"] if item["type"] == "SYSCALL"),
            key=lambda item: item["ts"],
        )
        for item in ordered:
            serial = re.search(r":(\d+)\)", item["line"])
            serial = serial.group(1) if serial else ""
            record = next((r for r in records.values() if r["serial"] == serial), None)
            if record:
                alert = make_alert(record, row["event_id"], row["label"], path.name)
                tracker.observe(alert, now=item["ts"])

        alert = make_alert(target, row["event_id"], row["label"], path.name, command=row["command"])
        ev = normalize(alert)
        if ev is None:
            raise RuntimeError(f"normalize returned None for {path.name}")
        ev["source"] = "auditd"
        ev["event_id"] = row["event_id"]
        ev["ground_truth"] = row["label"]
        ev["process"] = tracker.context_for(ev, now=row["ts"])
        if not ev["process"]:
            raise RuntimeError(f"No process context for {path.name} serial {row['serial']}")
        full_events.append(ev)

    ingest = []
    for row in manifest:
        alert = {
            "id": row["event_id"],
            "timestamp": row["ts"],
            "agent": {"name": HOST, "id": "pilot"},
            "data": {
                "srcuser": "1000",
                "command": row["command"],
                "audit": {
                    "id": row["serial"],
                    "uid": "1000",
                    "auid": "1000",
                },
            },
        }
        ev = normalize(alert)
        if ev is None:
            raise RuntimeError(f"normalize returned None in ingest for {row['source_file']}")
        ev["event_id"] = row["event_id"]
        ev["ground_truth"] = row["label"]
        ev["ts"] = row["ts"]
        ingest.append(ev)

    Path("/tmp/pilot_manifest_410.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    Path("/tmp/pilot_full_events.json").write_text(json.dumps(full_events, indent=2), encoding="utf-8")
    Path("/tmp/pilot_ingest.json").write_text(json.dumps(ingest, indent=2), encoding="utf-8")

    print(json.dumps({
        "capture_files": len(paths),
        "manifest_rows": len(manifest),
        "labels": dict(labels),
        "unique_templates": templates,
        "full_rows": len(full_events),
        "ingest_rows": len(ingest),
    }, indent=2))


if __name__ == "__main__":
    main()
