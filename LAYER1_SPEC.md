# 📥 LOTL-ARIA: Layer 1 Specification

## 1. Objective
Build a secure, asynchronous ingestion pipeline that receives raw Linux events from Wazuh, normalizes them, filters out benign noise, and saves high-signal events to a local database.

## 2. Context
Wazuh generates thousands of benign events per hour. Layer 1 acts as the "Triage Nurse," stopping the firehose and only passing suspicious events to Layer 2.

## 3. Data
- **Input:** Wazuh Manager `archives.json`.
- **Output:** SQLite `audit.db` (normalized events table).
- **Knowledge Base:** `data/gtfobins.json`.

## 4. Requirements
- **Flask Webhook:** Runs on port 5000.
- **Asynchronous Processing:** Uses `threading` to return `202 Accepted` immediately.
- **De-obfuscation:** Decodes Base64, Hex, ANSI-C.
- **Deduplication:** Hashes events and drops duplicates within 60 seconds.
- **Dynamic Filtering:** Drops `auditd` events if the binary is not in GTFOBins.
- **Provenance Labeling:** Marks the command as `untrusted`.

## 5. Edge Cases
- Duplicated logs from `auth.log` and `journald`.
- Missing fields in malformed JSON.
- The Wazuh forwarder requires `sudo` to read archives.

## 6. Constraints
- Strictly Python 3.10+.
- No system execution.

## 7. Done When
- Running `sudo find /var/log ...` successfully triggers the webhook and saves to SQLite.