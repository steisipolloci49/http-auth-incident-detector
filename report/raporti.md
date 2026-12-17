# Incident Investigation & Detector Evaluation Report

## 1. Overview & Objective
This lab builds a local **Python (FastAPI + SQLite)** application that logs HTTP requests and authentication events, generates normal traffic alongside synthetic-account login probing/attack scenarios across isolated `train` and `test` splits, compares two detection rules, reconstructs an incident timeline, and evaluates detections using **True Positives (TP)**, **False Positives (FP)**, and **False Negatives (FN)**.

## 2. Guiding Hypothesis
A correlation rule linking repeated authentication failures (`login_failed`) to a subsequent successful login (`login_success`) within a time window distinguishes probing/attack scenarios more accurately than a baseline rule that simply counts HTTP requests.

## 3. Architecture & Methodology
- **Local Web & Logging Service (`app/main.py` & `app/db.py`):** Exposes `GET /`, `GET /dashboard`, `POST /login`, and `GET /logs/summary`, persisting events into an SQLite database (`data/logs.db`) across two tables (`http_logs` and `auth_logs`), with support for dataset split tags (`train`/`test`), simulated client IPs (`x-client-ip`), and simulated timestamps (`x-sim-ts`).
- **Traffic Simulator (`simulator/generate_traffic.py`):** Generates 30 `train` sessions (`seed=42`) and 30 `test` sessions (`seed=99`), mixing normal user browsing (including occasional fast browsing and occasional typoed passwords) with synthetic-account probing/attack scenarios (`admin`, `test_user`, `guest`, `user1`, `support`, `dev_ops`) targeting accounts and recording ground-truth labels in `data/ground_truth.json`.
- **Train / Test Separation:** Detector thresholds are calibrated strictly on `train` and evaluated on unseen `test` traffic without tuning thresholds on `test`.

## 4. Detection Rules
- **Rule A — HTTP Request Rate Detector (`detectors/http_rate_detector.py`):** Counts HTTP requests per `client_ip` within a sliding `window_seconds` window and raises an alert when the count exceeds `max_requests`.
- **Rule B — Failed-to-Success Auth Correlation Detector (`detectors/auth_correlation_detector.py`):** Tracks authentication events per `client_ip` and raises an alert when at least `min_failures` `login_failed` events within `failure_window_seconds` are followed by a `login_success` within `success_after_seconds`.

## 5. Calibration on `train` & Evaluation on `test`

### 5.1. Calibration on `train` (60s HTTP window, 120s Auth window)
- **HTTP (`max_requests`):**
  - `max_requests = 5`: `TP=10, FP=6, FN=0 | F1=0.769`
  - `max_requests = 8`: `TP=2,  FP=4, FN=8 | F1=0.25`
  - `max_requests = 10`: `TP=0, FP=4, FN=10 | F1=0.0`
  - `max_requests = 14`: `TP=0, FP=0, FN=10 | F1=0.0`
- **Auth (`min_failures`):**
  - `min_failures = 2, 3, 4, 5`: `TP=8, FP=0, FN=2 | F1=0.889`

**Selected Thresholds from `train`:**
- **Rule A (HTTP):** `max_requests = 5`, `window_seconds = 60`
- **Rule B (Auth):** `min_failures = 2`, `failure_window_seconds = 120`, `success_after_seconds = 120`

### 5.2. Evaluation Results on `test`

| Detector | TP | FP | FN | Precision | Recall | F1-Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rule A (HTTP Count)** | 9 | 8 | 1 | 0.53 | 0.90 | 0.67 |
| **Rule B (Fail -> Success)** | 7 | 0 | 3 | 1.00 | 0.70 | 0.82 |

### 5.3. Findings & Error Analysis
- **Rule A (HTTP Count)** caught 9 out of 10 attacking IPs (`Recall = 0.90`) but produced **8 false positives (`FP = 8`)**, lowering precision to `0.53` and `F1` to `0.67` because raw request volume cannot distinguish normal bursts of page requests from suspicious login activity.
- **Rule B (Fail -> Success)** achieved **zero false positives (`FP = 0`, `Precision = 1.00`)** and **`F1 = 0.82`**, supporting the hypothesis that correlating failed authentication attempts with a subsequent successful login provides much stronger signal than HTTP request counting alone.
- **Rule B Alerts on `test` (7 True Positives — `TP = 7`):**
  - `10.0.0.52` | `user=steisi` | `7` failures (`2026-12-17T12:07:00+00:00` -> success `2026-12-17T12:07:40+00:00`)
  - `10.0.0.53` | `user=anja` | `6` failures (`2026-12-17T12:10:00+00:00` -> success `2026-12-17T12:10:31+00:00`)
  - `10.0.0.54` | `user=steisi` | `6` failures (`2026-12-17T12:13:00+00:00` -> success `2026-12-17T12:13:42+00:00`)
  - `10.0.0.55` | `user=anja` | `7` failures (`2026-12-17T12:16:00+00:00` -> success `2026-12-17T12:16:34+00:00`)
  - `10.0.0.56` | `user=eno` | `6` failures (`2026-12-17T12:19:00+00:00` -> success `2026-12-17T12:19:33+00:00`)
  - `10.0.0.57` | `user=eno` | `6` failures (`2026-12-17T12:22:00+00:00` -> success `2026-12-17T12:22:32+00:00`)
  - `10.0.0.59` | `user=gena` | `5` failures (`2026-12-17T12:28:00+00:00` -> success `2026-12-17T12:28:23+00:00`)
- **Rule B Missed Cases on `test` (3 False Negatives — `FN = 3`):**
  - `10.0.0.50`, `10.0.0.51`, and `10.0.0.58` correspond to `brute_force_failed_only` scenarios (failed login attempts with no subsequent `login_success`), so a rule specifically requiring `login_success` after failures does not trigger on them.

## 6. Timeline Reconstruction (`10.0.0.52` in `test`)

1. `[2026-12-17T12:07:00+00:00] [HTTP] POST /login -> 401`
2. `[2026-12-17T12:07:00+00:00] [AUTH] login_failed (user=support, reason=unknown_user)`
3. `[2026-12-17T12:07:04+00:00] [HTTP] POST /login -> 401`
4. `[2026-12-17T12:07:04+00:00] [AUTH] login_failed (user=test_user, reason=unknown_user)`
5. `[2026-12-17T12:07:12+00:00] [HTTP] POST /login -> 401`
6. `[2026-12-17T12:07:12+00:00] [AUTH] login_failed (user=steisi, reason=invalid_password)`
7. `[2026-12-17T12:07:19+00:00] [HTTP] POST /login -> 401`
8. `[2026-12-17T12:07:19+00:00] [AUTH] login_failed (user=steisi, reason=invalid_password)`
9. `[2026-12-17T12:07:25+00:00] [HTTP] POST /login -> 401`
10. `[2026-12-17T12:07:25+00:00] [AUTH] login_failed (user=steisi, reason=invalid_password)`
11. `[2026-12-17T12:07:29+00:00] [HTTP] POST /login -> 401`
12. `[2026-12-17T12:07:29+00:00] [AUTH] login_failed (user=steisi, reason=invalid_password)`
13. `[2026-12-17T12:07:37+00:00] [HTTP] POST /login -> 401`
14. `[2026-12-17T12:07:37+00:00] [AUTH] login_failed (user=steisi, reason=invalid_password)`
15. `[2026-12-17T12:07:40+00:00] [HTTP] POST /login -> 200`
16. `[2026-12-17T12:07:40+00:00] [AUTH] login_success (user=steisi, reason=valid_credentials)`

**Timeline Summary:** Between `12:07:00` and `12:07:37`, 7 failed login attempts (`401` / `login_failed`) occur—starting with synthetic usernames (`support`, `test_user` with `unknown_user`) and continuing against `steisi` (`invalid_password`). At `12:07:40` (40 seconds after the first failure), a valid login succeeds (`200` / `login_success` for `steisi`), triggering the correlation detector.

## 7. Limitations & Future Improvements
- Simulated traffic uses controlled headers (`x-client-ip`, `x-sim-ts`); production deployments should account for reverse proxies (`X-Forwarded-For`), rate limiting, account lockouts/backoff, and MFA.
- Pairing correlation rules with dedicated failed-login burst detection would reduce false negatives (`FN`) on unsuccessful brute-force attempts.