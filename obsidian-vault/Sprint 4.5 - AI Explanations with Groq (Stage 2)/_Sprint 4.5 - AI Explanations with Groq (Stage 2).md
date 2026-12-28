# Sprint 4.5 - AI Explanations with Groq (Stage 2)

**Goal:** An optional "Explain with AI" button that writes a short, plain-English explanation of an incident using Groq's free API. Described as an ENHANCEMENT in the report.  
**Status:** Done (2026-12-28)  
**Progress:** 12/12 tasks (100%)

## Decision (2026-12-27)
- Use a **free API: Groq**, chosen for its free tier and speed, and because its terms say it doesn't train on your data.
- It is **only for explanations**. Detection stays local: rules plus the Isolation Forest from Sprint 4.
- Code uses the OpenAI-compatible endpoint, so another free provider can be used by changing `.env` only.
- Feature is **off by default**. The app works fully without it (and offline).

## Phases
| Phase | Tasks done | Status |
|---|---|---|
| [[Sprint 4.5 - AI Explanations with Groq (Stage 2)/Phase 1 - Groq Setup\|Phase 1 - Groq Setup]] | 3/3 | Done |
| [[Sprint 4.5 - AI Explanations with Groq (Stage 2)/Phase 2 - Explainer Module\|Phase 2 - Explainer Module]] | 3/3 | Done |
| [[Sprint 4.5 - AI Explanations with Groq (Stage 2)/Phase 3 - Button and Storage\|Phase 3 - Button and Storage]] | 3/3 | Done |
| [[Sprint 4.5 - AI Explanations with Groq (Stage 2)/Phase 4 - Tests and Docs\|Phase 4 - Tests and Docs]] | 3/3 | Done |

## Result
Button works on real incidents in under 1.5 s; private data masked; 103 tests pass. See phase notes for the evaluation table and the privacy filter.

Back to [[00 Project Tracker]]
