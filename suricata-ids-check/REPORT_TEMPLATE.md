<!--
MANDATORY TEMPLATE — Suricata eve.json Analyzer
Every Lumo output of this skill MUST follow this template.
Do not remove sections. Replace all <placeholders>.
-->

# IDS Report - Security Event Triage & Response

## 🛡️ IPS verdict
> **`<% of alerts with action blocked>`% of alerts were BLOCKED by the IPS** (<N> / <total sev 1+2 alerts>): nothing got through, the incidents below are detection/tuning matters, not breaches.
<!-- 
- Compute the blocked percentage from the current run: alerts with
  alert.action == "blocked" divided by total kept (severity 1+2) alerts.
  - If ~100% blocked: use the sentence above ("nothing got through").
  - If some alerts were NOT blocked (action: allowed/alerted): invert the
    warning — "N alerts (X%) were NOT blocked and may have reached their
    target: treat as potential intrusions."
  - ALWAYS state the percentage explicitly. This section is the first thing
    the user reads: it decides between "tuning review" and "incident response".
-->

## 📊 Stats
- Source: `<URL used from config.conf>`
- Time window: `<first alert ts> → <last alert ts>`
- Total lines: `<N>` | Alerts: `<N>` | Medium: `<N>` | Critical: `<N>`
- After noise/real sorting: **grouped noise: `<N>` occurrences (`<nb groups>`) | qualified: `<N>`** | TP: `<N>` | Probable TP: `<N>` | FP: `<N>`

## 🔥 Real alerts (qualified)

| # | Time | Severity | Signature (SID) | Src → Dst | Verdict | Risk | Recommendation |
|---|------|----------|-----------------|-----------|---------|------|----------------|
| 1 | `<hh:mm:ss>` | 🔴 CRITICAL / 🟠 MEDIUM | `<signature>` (`<sid>`) | `<src ip> → <dst ip>` | `TP / PROBABLE TP / FP` | `CRITICAL / HIGH / MEDIUM / LOW / —` | `<concrete action: patch, block IP, isolate host, rotate creds, tune rule…>` |

<!--
Table rules:
- One row per QUALIFIED (real) alert. "(xN)" on the SID if > 1 occurrence.
- Order: Critical first, then Medium; descending risk.
- Confirmed FP → risk "—", recommendation = rule tuning/decommissioning.
- Never an empty cell: every recommendation is actionable and specific.
-->

## 🌫️ Noise summary
`<N>` noise groups / `<N>` occurrences were isolated (mass scans, blocklisted
sources, single blocked recon packets). No action needed beyond the
recommendations above; details omitted by design.

<!--
NO noise table, NO per-signature noise rows. One or two sentences maximum:
totals (groups + occurrences) and one pointer to the real-alert
recommendations. Optionally name the dominant signature family in one line.
-->

## 🎯 Top 3 actions
1. `<most urgent immediate action (highest risk)>`
2. `<next action>`
3. `<next action>`

## ⚠️ Limitations
- `<e.g.: N malformed lines ignored, medium alert sampling, verdict X to confirm…>`
