# Phase 3 - Button and Storage

**Sprint:** [[Sprint 4.5 - AI Explanations with Groq (Stage 2)/_Sprint 4.5 - AI Explanations with Groq (Stage 2)|Sprint 4.5 - AI Explanations with Groq (Stage 2)]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Use it from the incident page.

## Tasks
- [x] 'Explain with AI' button on the incident detail page (with a loading spinner)
- [x] Save the answer as an IncidentNote (no database change needed)
- [x] Label it clearly as 'AI-generated - verify before acting'

## Done when
Click the button on the 203.0.113.45 incident and the explanation appears as a note.

## Notes
- Route `POST /incidents/<id>/explain` in `routes/incidents.py`; helper `get_incident_logs()` shared with the detail page.
- Button on the incident page shows a spinner ("Asking the AI...") and blocks double clicks. When off, a hint explains how to turn it on.
- Saved as an `IncidentNote` by "AI Assistant", text starts with `[AI-generated - verify before acting]`, shown with a yellow **AI-generated** badge. No database change. Audit log `AI_EXPLANATION_ADDED` records who asked and which model (not the text).
