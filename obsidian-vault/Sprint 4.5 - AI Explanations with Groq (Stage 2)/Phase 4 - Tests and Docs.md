# Phase 4 - Tests and Docs

**Sprint:** [[Sprint 4.5 - AI Explanations with Groq (Stage 2)/_Sprint 4.5 - AI Explanations with Groq (Stage 2)|Sprint 4.5 - AI Explanations with Groq (Stage 2)]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Prove it works and explain it honestly.

## Tasks
- [x] Tests with a fake Groq response (pytest needs no internet and no key)
- [x] Live test on real incidents (SSH 203.0.113.45, Windows 203.0.113.99); record speed and quality
- [x] README setup steps + privacy note for the report (what is sent, what is hidden)

## Done when
pytest is green and README explains setup.

## Notes
- `tests/test_ai_explainer.py`: 17 tests with a fake reply (no key, no internet): masking IPs/usernames, nothing private in what is sent, 10-line limit, ML wording, all error cases, button hidden when off, note + audit saved, failure saves nothing. Full suite **103 passed** (was 86).
- Live test (2026-12-28, gpt-oss-20b), all facts correct, no private data:

| Incident | Time | Result |
|---|---|---|
| #7 SSH brute force 203.0.113.45 | 1.0 s | 17 failures, 5 masked users, block IP, check accounts |
| #11 Windows brute force 203.0.113.99 | 0.7 s | 12 failures in ~2 min, lock/reset accounts, block IP |
| #10 ML break-in 192.0.2.77 | 0.8 s | 86% failed then success, "score below zero", reset password |
| #1 web brute force 192.168.1.99 | 0.8 s | IP shown as [internal-ip-1], user as [user-1] |

- README section 12 rewritten (it still described the old web model) + new 12.1 setup and privacy note.
- Limit for the report: the AI can still word things oddly, so every answer is labelled "verify before acting".
