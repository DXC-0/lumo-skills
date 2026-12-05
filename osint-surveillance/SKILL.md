---
name: osint-surveillance
description: Daily OSINT surveillance of the user's public footprint across two identity scopes (PSEUDO persona and PERSONAL real identity), using public sources only, no API keys. Detects leak indexes, social networks, data brokers mentions and above all cross-links between the two scopes. Delivers a templated report in the run response.
---

# Skill: OSINT Surveillance

## Purpose
Detect PUBLIC information only, across TWO SEPARATE identity scopes:
- SCOPE PSEUDO — online persona (handle, pseudo emails, Mastodon, GitHub)
- SCOPE PERSONAL — real identity (name, personal emails, phone, city)
List everything found; no interpretation, no removal procedure, unless the user
requests it afterwards. No keyed APIs, no authentication.

## Config
Read `config.conf` (same folder). If a field is empty, skip that part and note it
in the report. NEVER mix the two scopes in the same query (see rule below).

## WEB SEARCH BUDGET MANAGEMENT (mandatory)
The web search budget is LIMITED for each run. Maximize coverage within it:
- PRIORITIZE by information value: Step 5 (cross-link detection) first, then
  Step 1 (real name + phone), then Step 4 (leak indexes), then Step 2 social
  platforms in the listed order, then Step 3 (brokers).
- Never spend the entire budget on a single step. Reserve roughly: 30% cross-link
  queries, 25% search engines, 20% leak indexes, 15% social networks, 10% brokers.
- One query = one search call. Do NOT re-run near-identical queries (duplicate
  queries waste budget for zero new information).
- If the budget is exhausted mid-step: STOP querying, note precisely which
  items were NOT covered in the Limitations section, and carry them over to
  the next run (they get top priority next run).
- If no cross-link/leak hit suggests deeper digging: prefer breadth (more
  distinct queries) over depth (many variations of the same query).

## ABSOLUTE RULE — Query segmentation
- ONE scope per query. A single query may contain multiple identifiers FROM THE
  SAME SCOPE ONLY (e.g. handle + "leak", or handle + site:github.com).
- NEVER combine PSEUDO and PERSONAL identifiers in one query — this is the primary
  goal: to detect whether any public source links the persona to the real identity.
- Split into SEVERAL SMALL successive queries rather than one big one. If the web
  search budget is exhausted, carry over what remains to the next run and note it.
- Minimal queries: one scope's identifier + max one qualifier (site:, "leak", etc.).
- Phone number: always query it alone, never alongside any other identifier.

## Step 1 — Search engines (general)
Separate queries, FR then EN sources, one per scope's identifier:
- REAL_NAME (variants: accent-transcribed é→e, + CITY if set)
- Handle, alone and with site: qualifiers
- Pseudo emails / personal emails, in leak-oriented queries (Step 4)
- Phone E164 then national format, in ISOLATED queries
Tag each result: relevance LOW / POSSIBLE / CONFIRMED.

## Step 2 — Social Networks & Forums
One query per platform, alternating scopes (never mixed). Cover, in this order:
1. PRIORITY platforms (dedicated query each): LinkedIn, GitHub, X (Twitter),
   Instagram (public), Facebook (public), TikTok, YouTube, Bluesky,
   Mastodon, Reddit, Threads, Snapchat, Pinterest, Telegram (public channels).
2. FALLBACK catch-all queries (covers any platform not listed above):
   - handle + "profile", handle + "compte", handle + forum
   - If the search budget runs out, carry over remaining platforms to the
     next run and note them in the Limitations section.
List everything found, including intentionally public profiles (no whitelist).

## Step 3 — Data brokers & directories
REAL_NAME queries (add CITY if set): US sites (Spokeo, FastPeopleSearch,
MyLife, TruePeopleSearch), FR directories (PagesBlanches, Infobel). Phone
reverse-lookup: SEPARATE query, phone alone. Report domain + type of exposed
data (address, age, relatives). No scraping of broker content.

## Step 4 — Public leak indexes (no key required)
- IntelligenceX: query via public web search ("intelix" + identifier) or
  web_extract on public result URLs from intelx.io.
- Pastes: handle + "leak", REAL_NAME + pastebin, site:pastebin.com, ghostbin.
- Email existence in public indexes: never download dumps, note existence +
  source only.
- If a source requires a key/registration: SKIP it, mention it as a limitation.

## Step 5 — CROSS-LINK DETECTION (key focus)
The primary objective is detecting PUBLIC LINKS between the two scopes. Query
each scope's main platforms for visible cross-references:
- Does the PSEUDO's profiles reveal real name or employer?
- Does the PERSONAL LinkedIn/real-name profiles reveal the handle?
- Any URL-pattern reuse (e.g. two profiles sharing the same auto-generated
  suffix) or identifier overlap between scopes?
Report every such link as CRITICAL finding, with source URL.

## Step 6 — Report (delivered in the Lumo run response)
MANDATORY: strictly follow the template `REPORT_TEMPLATE.md` located in the
same folder (`osint-surveillance/`). The template defines the exact structure,
tables, and severity badges. Do not deviate from it, do not omit sections;
if a section has no result, keep the section and write "No exposure found".
The Limitations section MUST list: queries skipped due to budget, sources
requiring key/registration, unreachable platforms, and items carried over
to the next run.

## Context
- Sensitivity: routine hygiene, no active threat. Sober tone.
- Rare name → few namesakes, but ALWAYS verify plausibility before tagging
  anything CONFIRMED.
- Languages: query FR + EN sources; report output in ENGLISH only.
- If web_search becomes unavailable, state the limitation in the report.
