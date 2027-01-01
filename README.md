# Network Intrusion Detection System · v0.2.0

A passive network monitoring lab for Windows and Python 3.12. The default demo uses documentation IP addresses and generates events in memory. It sends no probe packets. No extra packages, drivers or administrator rights are needed for the demo.

## Start

Extract the ZIP, open Start-Windows.cmd and press 1. Leave the terminal open. If necessary copy its private loopback URL into a browser. The demo takes about 9 seconds. Expect 73 synthetic TCP SYN packets, six alert transitions and a latest HIGH alert. Filter on Port spread to see three port spread alerts. Use Ctrl+C in the terminal to stop the session. Option 2 runs tests, with the Scapy test skipped when unavailable.

## Investigate

| Rule | Group | LOW / MEDIUM / HIGH within 10 seconds |
| --- | --- | --- |
| Port spread | source and destination IP | 5 / 10 / 20 distinct destination ports |
| Repeated SYN | source, destination and destination port | 12 / 25 / 50 initial SYN packets |

Alerts track upward threshold crossings, including after a quiet interval. Counts in the table are measured at crossing time. Port spread may be consistent with [MITRE ATT&CK T1046, Network Service Discovery](https://attack.mitre.org/techniques/T1046/). Check approved scanners, traffic baselines, application retries and endpoint logs before escalation. SYN packets do not establish successful connections or authentication failures.

## Optional live lab

Only monitor an adapter you have permission to observe. Install Npcap from https://npcap.com/ if needed. Follow https://scapy.readthedocs.io/en/latest/installation.html for Windows prerequisites. From PowerShell inside this folder run

    py -3.12 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install scapy==2.8.0
    .\.venv\Scripts\python.exe -B -m unittest -v
    .\.venv\Scripts\python.exe -B app.py --live

Option 3 uses that same environment. Select the permitted adapter and confirm YES. Check the terminal for driver or permissions errors. Stop with Ctrl+C. No blocking or automated response is performed.

## Limits and privacy

The sensor examines direct TCP over IPv4 or IPv6, ignoring payloads, UDP and complex encapsulation. Packet loss, capture restarts, slow activity and restricted network visibility can hide events. The live capture filter restarts every five seconds. Up to 2,048 active group records are kept. Eviction removes tracking history. The thresholds are educational examples. Confirm adapter permissions and capture behavior on each host.

The dashboard binds to 127.0.0.1. Keep the session URL private. SQLite stores up to 500 alert transitions in memory only. Export before stopping. The demo chart freezes at the final event.

## Review and export

Use the severity, rule, review and address filters together. Click Open on a row to review the evidence, change the status or add a private note. Reviews live in this browser tab until refresh or row eviction. Save review updates the local view only. The status appears in reports, but notes do not.

Masked CSV and Masked PDF export only the matching rows. IP addresses are replaced by IPv4 or IPv6 aliases in both files even if Show IPs on screen is enabled. Aliases are assigned independently per report. Use alert ID and session start to correlate records. The PDF is an alert table rather than a screenshot. The private URL and search field are excluded. Timing and port information remain visible. Check before sharing.

The local state endpoint supplies real IPs to the browser. Display masking is a presentation feature. Never share the session URL.

## Validation

[Demo report](docs/demo-report.pdf) and [demo CSV](docs/demo-alerts.csv) contain synthetic traffic. Run option 2 for 20 tests. The launcher prefers the local .venv for tests, falling back to the system interpreter. One optional packet test skips when Scapy is absent.

The previous v0.1 Windows lab recorded 108 TCP SYN packets and two LOW alerts. Recheck live capture locally after upgrading. No malware or active probing is needed.
