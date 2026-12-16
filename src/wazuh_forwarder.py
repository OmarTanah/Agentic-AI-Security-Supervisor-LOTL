#!/usr/bin/env python3
"""Tail Wazuh's decoded-event stream and forward every event to LOTL-ARIA.

Why not <integration>? integratord only forwards ALERTS (events that matched a rule),
so a LOTL command with no matching rule would never reach the agent.

Wazuh Manager setup (/var/ossec/etc/ossec.conf, <global>):
    <logall_json>yes</logall_json>      # writes ALL decoded events to archives.json
then: systemctl restart wazuh-manager
Run this on the Manager (or ship the file):  python3 src/wazuh_forwarder.py

Behaviour:
  * the position (inode, offset) is saved, so a restart resumes where it stopped (no lost events);
  * after log rotation the new file is read from its first line, and the old file is drained first;
  * events are sent in batches of up to 50 and retried with a growing delay;
  * a batch that cannot be delivered is written to a fallback file and re-sent at the next start.
"""

import hashlib
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

try:  # sudo resets the environment, so the token is normally read from the project's .env
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

log = logging.getLogger("lotl_aria.forwarder")

ROOT = Path(__file__).resolve().parents[1]
ARCHIVES = os.environ.get("WAZUH_ARCHIVES", "/var/ossec/logs/archives/archives.json")
HOOK = os.environ.get("ARIA_URL", "http://127.0.0.1:5000/wazuh/event")
TOKEN = os.environ.get("ARIA_WEBHOOK_TOKEN", "")
STATE_PATH = os.environ.get("ARIA_FORWARDER_STATE", str(ROOT / "data" / "forwarder_state.json"))
FALLBACK_PATH = os.environ.get("ARIA_FORWARDER_FALLBACK", str(ROOT / "data" / "forwarder_failed.jsonl"))
KEEP = ("sudo", "auditd", "audit")  # cheap pre-filter; the normalizer does the real check
BATCH_SIZE = 50
MAX_RETRIES = 5
RETRYABLE = {408, 425, 429, 500, 502, 503, 504}


def decoder_blob(event: dict) -> str:
    """Lower-case decoder name + location, used by the cheap pre-filter (tolerates odd shapes)."""
    decoder = event.get("decoder")
    name = decoder.get("name", "") if isinstance(decoder, dict) else ""
    return (str(name) + str(event.get("location", ""))).lower()


def wanted(event) -> bool:
    return isinstance(event, dict) and any(keyword in decoder_blob(event) for keyword in KEEP)


class Forwarder:
    def __init__(
        self,
        archives: str = ARCHIVES,
        hook: str = HOOK,
        token: str = TOKEN,
        state_path: str = STATE_PATH,
        fallback_path: str = FALLBACK_PATH,
        batch_size: int = BATCH_SIZE,
        max_retries: int = MAX_RETRIES,
        from_start: bool = False,
        sleep=time.sleep,
        opener=urllib.request.urlopen,
    ):
        self.archives, self.hook, self.token = archives, hook, token
        self.state_path, self.fallback_path = state_path, fallback_path
        self.batch_size, self.max_retries, self.from_start = batch_size, max_retries, from_start
        self.sleep, self.opener = sleep, opener
        self._file = None
        self._inode = None
        if batch_size < 1:
            raise ValueError("invalid batch size")
        self._offset = 0

    # ------------------------------------------------------------------ position state
    def _load_state(self) -> dict | None:
        try:
            with open(self.state_path, encoding="utf-8") as state_file:
                state = json.load(state_file)
            if (
                not isinstance(state, dict)
                or not isinstance(state.get("offset"), int)
                or "inode" not in state
            ):
                raise ValueError("invalid checkpoint")
            return state
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            log.error("Invalid checkpoint; replaying current archive")
            return {"inode": None, "offset": 0}

    def _save_state(self) -> None:
        if self._inode is None:
            return
        try:
            os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
            temp_path = self.state_path + ".tmp"
            with open(temp_path, "w", encoding="utf-8") as state_file:
                json.dump({"inode": self._inode, "offset": self._offset}, state_file)
                state_file.flush()
                os.fsync(state_file.fileno())
            os.replace(temp_path, self.state_path)  # atomic on Linux and on Windows
        except OSError as error:
            log.warning("could not save the forwarder position: %s", error)

    # ------------------------------------------------------------------ sending
    def _post(self, batch: list) -> None:
        request = urllib.request.Request(
            self.hook,
            data=json.dumps(batch).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "X-ARIA-Token": self.token},
        )
        with self.opener(request, timeout=60):
            pass

    def _send(self, batch: list) -> bool:
        """Send one batch, retrying temporary failures with a growing delay. False when it was not delivered."""
        delay = 1.0
        for attempt in range(1, self.max_retries + 1):
            try:
                self._post(batch)
                return True
            except urllib.error.HTTPError as error:
                if error.code not in RETRYABLE:
                    log.error("ARIA rejected the batch (HTTP %s); it will not be retried", error.code)
                    return False
                reason = f"HTTP {error.code}"
            except (urllib.error.URLError, OSError, ValueError) as error:
                reason = str(error)
            log.warning("forward failed (%s), attempt %s of %s", reason, attempt, self.max_retries)
            if attempt < self.max_retries:
                self.sleep(delay)
                delay = min(delay * 2, 30.0)
        return False

    def _save_failed(self, batch: list, *, oversized: bool = False) -> bool:
        """Acknowledge the local spool only after the data is flushed to disk."""
        path = self.fallback_path + (".oversized" if oversized else "")
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with os.fdopen(
                os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8"
            ) as file:
                for event in batch:
                    file.write(json.dumps(event, ensure_ascii=False) + "\n")
                file.flush()
                os.fsync(file.fileno())
            log.warning("Saved %s events to %s", len(batch), path)
            return True
        except OSError as error:
            log.error("Cannot persist undelivered batch (%s)", type(error).__name__)
            return False

    def _chunks(self, events: list):
        """Apply count and wire-size limits to both live and replayed records."""
        batch = []
        size = 2
        for event in events:
            width = len(json.dumps(event).encode("utf-8"))
            if batch and (len(batch) >= min(self.batch_size, 100) or size + width + 2 > 262144):
                yield batch, False
                batch = []
                size = 2
            if width + 2 > 262144:
                yield [event], True
                continue
            size += width + (2 if batch else 0)
            batch.append(event)
        if batch:
            yield batch, False

    def _flush(self, batch: list) -> tuple[int, bool]:
        delivered = 0
        for chunk, oversized in self._chunks(batch):
            if oversized:
                if not self._save_failed(chunk, oversized=True):
                    return delivered, False
            elif self._send(chunk):
                delivered += len(chunk)
            elif not self._save_failed(chunk):
                return delivered, False
        return delivered, True

    def replay_failed(self) -> int:
        """Replace the spool atomically; a failed write preserves the previous file."""
        try:
            with open(self.fallback_path, encoding="utf-8") as f:
                events = [json.loads(line) for line in f if line.strip()]
        except FileNotFoundError:
            return 0
        except (OSError, ValueError) as exc:
            log.error("Spool unreadable (%s); retained for recovery", type(exc).__name__)
            return 0
        sent, remaining = 0, []
        for chunk, oversized in self._chunks(events):
            if oversized:
                if not self._save_failed(chunk, oversized=True):
                    remaining.extend(chunk)
            elif self._send(chunk):
                sent += len(chunk)
            else:
                remaining.extend(chunk)
        try:
            if remaining:
                tmp = self.fallback_path + ".tmp"
                with os.fdopen(
                    os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8"
                ) as f:
                    for event in remaining:
                        f.write(json.dumps(event, ensure_ascii=False) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, self.fallback_path)
            else:
                os.remove(self.fallback_path)
        except OSError as error:
            log.warning("Could not update spool (%s)", type(error).__name__)
        return sent

    # ------------------------------------------------------------------ reading
    def _open_at(self, inode: int, offset: int) -> None:
        self._close()
        self._file = open(self.archives, "rb")
        self._inode, self._offset = inode, offset
        self._save_state()

    def _close(self) -> None:
        if self._file is not None:
            self._file.close()
        self._file = None

    def _initial_position(self, stat_result) -> None:
        state = self._load_state()
        size = stat_result.st_size
        if state and state.get("inode") == stat_result.st_ino and 0 <= int(state.get("offset", -1)) <= size:
            offset = int(state["offset"])  # resume where the last run stopped
        elif state:
            offset = 0  # the file was rotated while we were down
        else:
            offset = 0 if self.from_start else size  # first run: only new events
        self._open_at(stat_result.st_ino, offset)

    def _drain(self) -> int:
        """Advance only to a durably delivered or spooled boundary, even on interruption."""
        self._blocked = False
        self._file.seek(self._offset)
        delivered = 0
        while True:
            batch = []
            end = self._offset
            while len(batch) < self.batch_size:
                line = self._file.readline()
                if not line or not line.endswith(b"\n"):
                    break
                start = end
                end += len(line)
                try:
                    event = json.loads(line.decode("utf-8", errors="replace"))
                except ValueError:
                    log.warning("Skipping malformed JSON at byte %s", start)
                    continue
                if wanted(event):
                    if not event.get("id") and not event.get("timestamp"):
                        event["id"] = hashlib.sha256(f"{self._inode}:{start}:".encode() + line).hexdigest()
                    batch.append(event)
            sent, ok = self._flush(batch)
            delivered += sent
            if not ok:
                self._blocked = True
                log.error("Holding archive offset %s until delivery or spool succeeds", self._offset)
                break
            if end != self._offset:
                self._offset = end
                self._save_state()
            if len(batch) < self.batch_size:
                break
        return delivered

    def poll_once(self) -> int:
        """Forward everything that is available now. Safe to call in a loop."""
        try:
            stat_result = os.stat(self.archives)
        except FileNotFoundError:
            if self._file is None:
                return 0
            stat_result = None  # the file vanished during rotation: finish the old one first
        if self._file is None:
            self._initial_position(stat_result)
        forwarded = self._drain()
        if self._blocked:
            return forwarded
        try:
            current = os.stat(self.archives)
        except FileNotFoundError:
            return forwarded
        if current.st_ino != self._inode or current.st_size < self._offset:  # rotated or truncated
            self._open_at(current.st_ino, 0)
            forwarded += self._drain()
        return forwarded

    def run_forever(self) -> None:
        replayed = self.replay_failed()
        if replayed:
            log.info("re-sent %s events saved by an earlier run", replayed)
        log.info("forwarding %s -> %s", self.archives, self.hook)
        next_retry = time.monotonic() + 60
        try:
            while True:
                if time.monotonic() >= next_retry:
                    self.replay_failed()
                    next_retry = time.monotonic() + 60
                if not self.poll_once():
                    self.sleep(0.5)
        except KeyboardInterrupt:
            self._save_state()
            self._close()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if not TOKEN:
        raise SystemExit("ARIA_WEBHOOK_TOKEN is not set (environment or .env). Refusing to start.")
    Forwarder(from_start=os.environ.get("ARIA_FORWARDER_FROM_START") == "1").run_forever()


if __name__ == "__main__":
    sys.exit(main())
