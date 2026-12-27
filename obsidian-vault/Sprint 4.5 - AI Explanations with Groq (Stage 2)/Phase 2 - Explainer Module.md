# Phase 2 - Explainer Module

**Sprint:** [[Sprint 4.5 - AI Explanations with Groq (Stage 2)/_Sprint 4.5 - AI Explanations with Groq (Stage 2)|Sprint 4.5 - AI Explanations with Groq (Stage 2)]]  
**Status:** Not started  
**Progress:** 0/3 tasks

## Goal
Code that turns an incident into a short plain-English explanation.

## Tasks
- [ ] modules/ai_explainer.py: build prompt from incident + a few log lines, call Groq (OpenAI-compatible endpoint, so the provider can be changed in .env)
- [ ] Privacy filter: hide internal IPs (10.x, 172.16-31.x, 192.168.x) and usernames before sending
- [ ] Clear errors: no key, no internet, rate limit -> 'AI explanation unavailable', rest of app keeps working

## Done when
Calling the module with a real incident returns 3-4 sentences, with no internal IPs or usernames in what was sent.

## Notes
- 
