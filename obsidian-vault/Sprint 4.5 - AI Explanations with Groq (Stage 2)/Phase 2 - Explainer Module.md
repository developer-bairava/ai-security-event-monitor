# Phase 2 - Explainer Module

**Sprint:** [[Sprint 4.5 - AI Explanations with Groq (Stage 2)/_Sprint 4.5 - AI Explanations with Groq (Stage 2)|Sprint 4.5 - AI Explanations with Groq (Stage 2)]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Code that turns an incident into a short plain-English explanation.

## Tasks
- [x] modules/ai_explainer.py: build prompt from incident + a few log lines, call Groq (OpenAI-compatible endpoint, so the provider can be changed in .env)
- [x] Privacy filter: hide internal IPs (10.x, 172.16-31.x, 192.168.x) and usernames before sending
- [x] Clear errors: no key, no internet, rate limit -> 'AI explanation unavailable', rest of app keeps working

## Done when
Calling the module with a real incident returns 3-4 sentences, with no internal IPs or usernames in what was sent.

## Notes
- `modules/ai_explainer.py`: `build_incident_summary()` -> masked text; `explain_incident()` -> calls `post_chat_completion()` (standard library `urllib`, **no new package**). OpenAI-compatible, so changing provider = change `.env`.
- Prompt: friendly analyst, 3-4 plain sentences (what happened, why suspicious, what to do), only use given facts, keep placeholders, "score below 0 = unusual; contamination is not a threshold".
- Privacy filter (`PrivacyMasker`): internal IPs 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16 -> `[internal-ip-N]`; **all** usernames -> `[user-N]`, learned from all the incident's logs and from "Target username(s): ..." in the description. Whole words only (`/admin/login`, `admin.php` stay). Public attacker IPs kept. Raw log lines and host names are **never** sent; only 10 summarised events.
- Bugs found in live testing and fixed: (1) username `ubuntu` leaked because only the 10 sent lines were scanned; (2) web log usernames were only in the description (`admin`); (3) the model called contamination 0.02 a "threshold" -> ML incidents now send "Model setting: ... (not a score threshold)".
- Errors -> friendly message: off / no key / 401-403 key rejected / 429 free limit / other HTTP / no internet or timeout / bad or empty reply.
