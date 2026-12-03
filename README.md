# Apigee Model Armor Limit-Breaker (`<= 10 MB` Inline Sanitization)

Production reference implementation of the **Two-Path Apigee X + Cloud Run + Google Cloud Model Armor** sanitization architecture for **documents (PDF, DOCX, CSV), text, and images up to Apigee's 10 MiB payload ceiling** — breaking Model Armor's native **4 MB file/image cap**, **5 embedded images/document cap**, **0.5 MB SDP text cap**, and **65,536-token limit** with **Zero Document AI** and strict **fail-closed `executionState`** enforcement.

---

## Architecture Overview

1. **Apigee X Proxy ([`proxy/model-armor-limit-breaker-proxy/`](./proxy/model-armor-limit-breaker-proxy/apiproxy/proxies/default.xml)):**
   - Edge `VA-VerifyApiKey` + `SA-SpikeArrest` (`300pm`) quota protection.
   - Raw payload pass-through via `AM-PrepareSanitizeRequest` (`<Copy source="request"><Payload>true</Payload></Copy>` — zero UTF-8 binary corruption) + `SC-CallCloudRunGateway` (`<GoogleIDToken>`, `25s` timeout).
   - Zero-JavaScript verdict extraction (`EV-ExtractVerdict` reading flat `X-Armor-*` headers), deterministic `RF-BlockUnsafe` (`403`), `RF-FailClosed` (`503`), and hardened `AM-ReturnAllowReport` (`createNew="true"`, zero `x-apikey` echo, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).
2. **Stateless Cloud Run Gateway ([`src/armor_gateway/`](./src/armor_gateway/)):**
   - **6-Point In-Memory Pre-Flight Gate (`parser.py`):** Magic-byte allow-list, size (`<= 10 MiB`), encrypted-file rejection, text byte/token estimation, URL count (`> 256` batching), and per-page embedded image placement count (`> 5` gate aligned with Model Armor's internal counter).
   - **Path A — Fast Path (`<= 4 MB`, `<= 5` image placements, `<= 60k` tokens, `<= 480 KB` text, supported formats):** Direct Multimodal Model Armor call with automatic fallback to Path B if an unexpected `EXECUTION_SKIPPED` occurs.
   - **Path B — Custom Pre-Processing (Zero Document AI, Zero Layout Parser):**
     - Fast in-memory Digital Parsing (`PyMuPDF` for PDFs, `defusedxml` zero-XXE for DOCX).
     - Dual-bounded overlapping text chunker (`<= 240 KB UTF-8`, `<= 58k tokens`, `2,048`-char overlap) + 200-URL batching.
     - `xref` + SHA-256 image deduplication, slide-deck composite rendering, micro-sliver white-canvas padding (`min_edge >= 64px`, `aspect <= 10:1` preserving 100% of pixels), density-aware `> 4 MB` image compression/tiling, and 150 DPI scanned-page rendering for **Model Armor's Built-in OCR**.
     - Concurrent HTTP/2 fan-out with **Fail-Fast cancellation** on first `MATCH_FOUND` and strict **Fail-Closed** enforcement on any `EXECUTION_SKIPPED` / timeout / error.
   - **Optional Dual-Template SDP + Multimodal Support:** Set `MODEL_ARMOR_SDP_LOCATION` + `MODEL_ARMOR_SDP_TEMPLATE_ID` to pair a regional SDP-enabled template (e.g., `us-central1`) with a `us`/`eu` Multimodal Image + Built-in OCR template in parallel.

---

## Project Layout

```text
.
├── Dockerfile                          # Hardened non-root Python 3.12 container for Cloud Run
├── requirements.txt                    # Pinned dependencies (FastAPI, httpx[http2], PyMuPDF, Pillow, defusedxml)
├── src/armor_gateway/
│   ├── config.py                       # 100% env-driven configuration (zero hardcoded secrets)
│   ├── main.py                         # FastAPI POST /v1/sanitize (raw, multipart, Base64 JSON)
│   ├── parser.py                       # 6-point Pre-Flight, Digital Parser, Chunker, Image Normalizer
│   ├── engine.py                       # Two-Path orchestrator, Fail-Fast cancellation, Fail-Closed aggregator
│   ├── model_armor_client.py           # Persistent HTTP/2 ADC client with dual-template SDP routing
│   ├── models.py                       # Pydantic report & verdict schemas
│   └── security.py                     # Timing-safe auth, rate limiter, filename sanitization, security headers
├── proxy/model-armor-limit-breaker-proxy/
│   └── apiproxy/                       # Complete Apigee X API Proxy bundle (8 policies)
├── scripts/
│   ├── deploy_apigee_proxy.py          # Imports & deploys Apigee X proxy, API Product & Developer App
│   ├── test_client_data_via_apigee.py  # Batch PDF + stress/adversarial live E2E test harness
│   ├── test_10mb_combined_pdf.py       # 10 MB combined PDF + >10 MiB Apigee boundary test
│   └── test_multimodal_sdp_suite.py    # 12-scenario Sensitive Data (SDP), Image (>4 MB) & CSV live suite
└── tests/
    └── test_gateway_unit.py            # Offline pytest unit & regression tests (10/10 passing)
```

---

## Quick Start

### 1. Local Development & Unit Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src pytest -v
```

### 2. Deploy Gateway to Cloud Run (Private / IAM-Locked)

```bash
export GCP_PROJECT_ID="<your-gcp-project-id>"
export REGION="us-central1"
export GATEWAY_SA="apigee-armor-sa@${GCP_PROJECT_ID}.iam.gserviceaccount.com"

gcloud run deploy model-armor-apigee-gateway \
  --source . \
  --project "${GCP_PROJECT_ID}" \
  --region "${REGION}" \
  --service-account "${GATEWAY_SA}" \
  --no-allow-unauthenticated \
  --min-instances 1 \
  --max-instances 5 \
  --memory 2Gi \
  --cpu 2 \
  --no-cpu-throttling \
  --timeout 30 \
  --set-env-vars "GCP_PROJECT_ID=${GCP_PROJECT_ID},MODEL_ARMOR_LOCATION=us,MODEL_ARMOR_TEMPLATE_ID=apigee-multimodal-guard,ENVIRONMENT=prod"
```

*(Optional: add `MODEL_ARMOR_SDP_LOCATION=us-central1,MODEL_ARMOR_SDP_TEMPLATE_ID=<your-sdp-template-id>` to run companion Sensitive Data Protection in parallel with Multimodal `us` OCR/Vision.)*

### 3. Deploy Apigee X Proxy, API Product & Developer App

```bash
export GCP_PROJECT_ID="<your-gcp-project-id>"
export APIGEE_ENV="eval"
export APIGEE_DEVELOPER_EMAIL="<developer-email>"
export APIGEE_PROXY_SA="apigee-armor-sa@${GCP_PROJECT_ID}.iam.gserviceaccount.com"

.venv/bin/python scripts/deploy_apigee_proxy.py "https://<your-cloud-run-url>"
```

### 4. Run Live End-to-End Suites via Apigee X

```bash
export APIGEE_BASE_URL="https://<your-apigee-host>/v1/armor-sanitize"
export APIGEE_API_KEY="<your-apigee-consumer-key>"

# 12-scenario Sensitive Data (SDP), Embedded-Image (5 vs 8), Standalone Image (>4 MB) & CSV (>0.5 MB) suite
.venv/bin/python scripts/test_multimodal_sdp_suite.py

# 10 MB combined PDF + >10 MiB Apigee edge boundary proof
.venv/bin/python scripts/test_10mb_combined_pdf.py
```

---

## Verified Benchmark Summary (Live Apigee X → Cloud Run → Model Armor)

| Test Category | Live Scenarios | Outcome | Silent Skips |
| :--- | :-: | :--- | :-: |
| Enterprise PDFs (`123 KB – 3.25 MB`, Fast Path & `> 5` Images) | 26 | 26/26 `HTTP 200 ALLOW` (`20` Fast Path, `6` Custom Path) | **0** |
| Combined 10 MB PDF (`10.17 MB / 9.70 MiB`, 180 pages, 134 img placements) | 2 | Clean: `HTTP 200 ALLOW` (`8.55 s` gw, 35 calls, `76%` dedup saved); PI: `HTTP 403 BLOCKED` (1 call, `97%` Fail-Fast saved) | **0** |
| Over `10 MiB` Edge Boundary (`10.69 MB / 10.19 MiB`) | 1 | `HTTP 413` (`protocol.http.TooBigBody`, 0 backend calls) | **0** |
| Sensitive PDFs (`<= 4 MB` & `> 4 MB`, synthetic Luhn test cards + ITIN) | 2 | 2/2 `HTTP 403 BLOCKED` (`sdp:MATCH_FOUND`, Fail-Fast on `> 4 MB`) | **0** |
| Embedded-Image PDFs (`5` images vs `8` images + Built-in OCR injection) | 3 | 5-img `FAST_PATH` `200`, 8-img clean `200`, 8-img OCR injection `403` | **0** |
| Standalone Images (`<= 4 MB` & `6.64 MB` clean + Built-in OCR injection) | 4 | 2× `200 ALLOW`, 2× `403 BLOCKED` via Built-in OCR (Zero Doc AI) | **0** |
| CSV Files (Clean, Sensitive `<= 0.5 MB`, Sensitive `1.06 MB / 304k` tokens) | 3 | 1× `200 ALLOW`, 2× `403 BLOCKED` (`sdp:MATCH_FOUND` in `149–256 ms` gw) | **0** |
| Edge Auth & Encrypted Fail-Closed Checks | 5 | Unauth `401`, AES-256 encrypted `403` (0 MA calls), `> 4 MB` stress & OCR `200`/`403` | **0** |

---

## Security Controls

- Zero hardcoded secrets, API keys, service account keys, or PII in source code.
- Cloud Run locked down with `--no-allow-unauthenticated`; Apigee authenticates exclusively via OIDC `<GoogleIDToken>`.
- Targetless Apigee proxy builds a fresh response (`createNew="true"`) so `x-apikey` is never echoed back.
- Strict fail-closed handling on encrypted PDFs, decompression/pixel bombs, zip-slip traversal, XML XXE (`defusedxml`), `EXECUTION_SKIPPED`, and timeouts.
