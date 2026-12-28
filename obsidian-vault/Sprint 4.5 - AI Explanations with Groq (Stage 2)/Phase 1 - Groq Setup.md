# Phase 1 - Groq Setup

**Sprint:** [[Sprint 4.5 - AI Explanations with Groq (Stage 2)/_Sprint 4.5 - AI Explanations with Groq (Stage 2)|Sprint 4.5 - AI Explanations with Groq (Stage 2)]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Get a free Groq API key and add the settings.

## Tasks
- [x] Create free Groq account and API key (I do this myself, never paste the key in chat)
- [x] Add AI settings to config.py and .env.example (AI_EXPLAIN_ENABLED, AI_API_BASE_URL, AI_API_KEY, AI_MODEL)
- [x] Check Groq's current free limits, available models and data terms; write them in Notes

## Done when
The key is in .env (not in git) and a test call works.

## Notes
- Key created by me on console.groq.com and put in `.env` only (not in git). The first key was pasted in chat by mistake, so it was **deleted and replaced** - lesson: keys never go in chat.
- Settings in `config.py` / `.env.example`: `AI_EXPLAIN_ENABLED` (default false), `AI_API_BASE_URL` (default `https://api.groq.com/openai/v1`), `AI_API_KEY`, `AI_MODEL` (default `openai/gpt-oss-20b`), `AI_TIMEOUT_SECONDS` (30). Tests force the feature off and the key empty.
- Models my key can use (2026-12-28): openai/gpt-oss-20b, openai/gpt-oss-120b, qwen/qwen3.8-27b, allam-2-7b (+ speech/guard models). Chose **gpt-oss-20b**: fast (~0.6 s), good plain English.
- My account's limits for gpt-oss-20b (from the API response headers): **100 requests/day, 8,000 tokens/minute**. Docs: https://console.groq.com/docs/rate-limits (exact values: console -> Settings -> Limits). One explanation uses ~500-900 tokens, so about 100 explanations a day.
- Data terms (checked 2026-12-28):
  - Services Agreement 4.2: Groq "is not permitted to use Inputs or Outputs for training or fine-tuning" (https://console.groq.com/docs/legal/services-agreement).
  - By default Groq does not retain inference data; logs for abuse/reliability may be kept up to 30 days; Zero Data Retention can be turned on in Data Controls (https://console.groq.com/docs/your-data).
  - Data is processed in the USA - another reason we mask private data first.
