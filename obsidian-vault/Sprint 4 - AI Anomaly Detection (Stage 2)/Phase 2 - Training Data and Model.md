# Phase 2 - Training Data and Model

**Sprint:** [[Sprint 4 - AI Anomaly Detection (Stage 2)/_Sprint 4 - AI Anomaly Detection (Stage 2)|Sprint 4 - AI Anomaly Detection (Stage 2)]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Train on normal login behaviour.

## Tasks
- [x] Build normal baseline (synthetic or clean logs)
- [x] Choose contamination value and explain it
- [x] Retrain button still works

## Done when
Model flags the attacker IP but not normal users.

## Notes
- 2026-12-27: Training data has **2,500 rows: 98% normal behaviour + 2% attack-like rows** (`generate_training_data`).
  - Normal: 1–6 attempts per hour, the occasional typo retried within seconds, a few people who give up after 1–2 tries, about 8% at night.
  - Attack-like: brute force, credential stuffing, break-in, low-and-slow.
- **Why some attacks are in the training data:** with only normal rows, "success after failures" was always 0, and an Isolation Forest can't learn from a column that never changes, so it missed the break-in. Real logs always contain a few attacks anyway. The model is **never told which rows are attacks**, so it is still **unsupervised**.
- **contamination = 0.02.** Viva explanation: "contamination is the share of unusual rows we expect in the data. Our training data has 2% attack-like rows, so we set 0.02. A higher value (the old 0.05) makes more false alarms; a lower value misses attacks."
- Model saved as a bundle `{model, features, version 2}`. A model saved with **old features is retrained automatically** instead of crashing the app (tested).
- **One ML incident per IP** per upload (the window with the worst score).
- Retrain button checked in the live app: success message shown and the model file updated.
