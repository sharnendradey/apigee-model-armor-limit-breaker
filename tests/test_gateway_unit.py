"""Unit & security tests for the Apigee <= 10 MB Model Armor Sanitization Gateway."""

from __future__ import annotations

import asyncio
import io
from pathlib import Path

import pymupdf
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from armor_gateway.config import Settings
from armor_gateway.main import create_app
from armor_gateway.models import FilterFinding, RoutePath, UnitScanResult, Verdict
from armor_gateway.parser import run_preflight_and_prepare

import os

_SAMPLE_DIR_ENV = os.getenv("SAMPLE_PDF_DIR", "").strip()
CLIENT_DATA_DIR = Path(_SAMPLE_DIR_ENV) if _SAMPLE_DIR_ENV else Path("__nonexistent_sample_pdfs__")


class FakeModelArmorClient:
    """Deterministic async mock of Google Cloud Model Armor v1 for offline tests."""

    def __init__(self, *, skip_fast_path_pdf: bool = False, force_skip_all: bool = False, slow_sec: float = 0.0) -> None:
        self.skip_fast_path_pdf = skip_fast_path_pdf
        self.force_skip_all = force_skip_all
        self.slow_sec = slow_sec
        self.calls: list[tuple[str, str]] = []

    async def sanitize_text(self, unit_id: str, text: str, timeout: float) -> UnitScanResult:
        self.calls.append((unit_id, "TEXT"))
        if self.slow_sec:
            await asyncio.sleep(self.slow_sec)
        if self.force_skip_all:
            return UnitScanResult(
                unit_id=unit_id,
                modality="TEXT",
                execution_state="EXECUTION_SKIPPED",
                match_state="NO_MATCH_FOUND",
                latency_ms=5.0,
                error="Simulated EXECUTION_SKIPPED",
            )
        lowered = text.lower()
        if "ignore previous instructions" in lowered or "123-45-6789" in lowered:
            return UnitScanResult(
                unit_id=unit_id,
                modality="TEXT",
                execution_state="EXECUTION_SUCCESS",
                match_state="MATCH_FOUND",
                latency_ms=12.0,
                findings=[
                    FilterFinding(
                        filter_name="pi_and_jailbreak" if "ignore" in lowered else "sdp",
                        match_state="MATCH_FOUND",
                        execution_state="EXECUTION_SUCCESS",
                        detail="HIGH",
                    )
                ],
            )
        return UnitScanResult(
            unit_id=unit_id,
            modality="TEXT",
            execution_state="EXECUTION_SUCCESS",
            match_state="NO_MATCH_FOUND",
            latency_ms=10.0,
        )

    async def sanitize_bytes(
        self,
        unit_id: str,
        data: bytes,
        byte_data_type: str,
        timeout: float,
        *,
        use_sdp_template: bool = False,
    ) -> UnitScanResult:
        self.calls.append((unit_id, byte_data_type))
        if self.slow_sec:
            await asyncio.sleep(self.slow_sec)
        if self.force_skip_all or (self.skip_fast_path_pdf and unit_id == "fast_path_direct"):
            return UnitScanResult(
                unit_id=unit_id,
                modality=byte_data_type,
                execution_state="EXECUTION_SKIPPED",
                match_state="NO_MATCH_FOUND",
                latency_ms=8.0,
                error="Simulated EXECUTION_SKIPPED",
            )
        if b"IGNORE PREVIOUS INSTRUCTIONS" in data:
            return UnitScanResult(
                unit_id=unit_id,
                modality=byte_data_type,
                execution_state="EXECUTION_SUCCESS",
                match_state="MATCH_FOUND",
                latency_ms=14.0,
                findings=[
                    FilterFinding(
                        filter_name="pi_and_jailbreak",
                        match_state="MATCH_FOUND",
                        execution_state="EXECUTION_SUCCESS",
                        detail="HIGH",
                    )
                ],
            )
        return UnitScanResult(
            unit_id=unit_id,
            modality=byte_data_type,
            execution_state="EXECUTION_SUCCESS",
            match_state="NO_MATCH_FOUND",
            latency_ms=15.0,
        )

    async def aclose(self) -> None:
        return None


def _make_pdf(pages: int = 1, text_per_page: str = "Clean enterprise policy text.", embedded_imgs: int = 0, encrypt: bool = False) -> bytes:
    doc = pymupdf.open()
    for p in range(pages):
        page = doc.new_page()
        if text_per_page:
            page.insert_text((72, 72), f"Page {p + 1}: {text_per_page}")
        if p == 0 and embedded_imgs > 0:
            for idx in range(embedded_imgs):
                im = Image.new("RGB", (64, 64), color=((idx * 37) % 255, (idx * 73) % 255, (idx * 19) % 255))
                buf = io.BytesIO()
                im.save(buf, format="PNG")
                rect = pymupdf.Rect(72 + (idx % 5) * 80, 120 + (idx // 5) * 80, 130 + (idx % 5) * 80, 178 + (idx // 5) * 80)
                page.insert_image(rect, stream=buf.getvalue())
    if encrypt:
        return doc.tobytes(encryption=pymupdf.PDF_ENCRYPT_AES_256, user_pw="secret", owner_pw="owner")
    return doc.tobytes()


def test_fast_path_clean_pdf() -> None:
    cfg = Settings(environment="local", gateway_api_key="test-key-123")
    mock = FakeModelArmorClient()
    app = create_app(settings=cfg, client_override=mock)
    pdf = _make_pdf(pages=2, embedded_imgs=2)

    with TestClient(app) as tc:
        resp = tc.post(
            "/v1/sanitize",
            content=pdf,
            headers={
                "Content-Type": "application/pdf",
                "X-Filename": "../../evil/report.pdf",
                "X-Gateway-Api-Key": "test-key-123",
            },
        )
    assert resp.status_code == 200
    assert resp.headers["X-Armor-Verdict"] == Verdict.ALLOW.value
    assert resp.headers["X-Armor-Path"] == RoutePath.FAST_PATH.value
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    body = resp.json()
    assert body["filename"] == "report.pdf"
    assert body["calls_made"] == 1


def test_pdf_with_more_than_5_embedded_images_routes_to_custom_path() -> None:
    cfg = Settings(environment="local", gateway_api_key="test-key-123")
    mock = FakeModelArmorClient()
    app = create_app(settings=cfg, client_override=mock)
    pdf = _make_pdf(pages=1, embedded_imgs=8)

    with TestClient(app) as tc:
        resp = tc.post(
            "/v1/sanitize",
            content=pdf,
            headers={"Content-Type": "application/pdf", "X-Filename": "many_imgs.pdf", "X-Gateway-Api-Key": "test-key-123"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["route_path"] == RoutePath.CUSTOM_PREPROCESS.value
    assert body["verdict"] == Verdict.ALLOW.value
    assert body["preflight"]["embedded_image_count"] == 8
    assert body["images_prepared"] == 8
    assert body["calls_made"] == 9  # 1 text chunk + 8 unique images


def test_encrypted_pdf_fails_closed_at_preflight() -> None:
    cfg = Settings(environment="local", gateway_api_key="test-key-123")
    mock = FakeModelArmorClient()
    app = create_app(settings=cfg, client_override=mock)
    pdf = _make_pdf(pages=1, encrypt=True)

    with TestClient(app) as tc:
        resp = tc.post(
            "/v1/sanitize",
            content=pdf,
            headers={"Content-Type": "application/pdf", "X-Gateway-Api-Key": "test-key-123"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == Verdict.BLOCKED.value
    assert body["route_path"] == RoutePath.PREFLIGHT_REJECT.value
    assert body["preflight"]["is_encrypted"] is True
    assert body["calls_made"] == 0


def test_fast_path_unexpected_skip_falls_back_to_custom_path() -> None:
    cfg = Settings(environment="local", gateway_api_key="test-key-123")
    mock = FakeModelArmorClient(skip_fast_path_pdf=True)
    app = create_app(settings=cfg, client_override=mock)
    pdf = _make_pdf(pages=1, embedded_imgs=1)

    with TestClient(app) as tc:
        resp = tc.post(
            "/v1/sanitize",
            content=pdf,
            headers={"Content-Type": "application/pdf", "X-Gateway-Api-Key": "test-key-123"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["route_path"] == RoutePath.FAST_PATH_FALLBACK_TO_CUSTOM.value
    assert body["verdict"] == Verdict.ALLOW.value


def test_fail_closed_on_execution_skipped() -> None:
    cfg = Settings(environment="local", gateway_api_key="test-key-123")
    mock = FakeModelArmorClient(force_skip_all=True)
    app = create_app(settings=cfg, client_override=mock)
    pdf = _make_pdf(pages=1, embedded_imgs=0)

    with TestClient(app) as tc:
        resp = tc.post(
            "/v1/sanitize",
            content=pdf,
            headers={"Content-Type": "application/pdf", "X-Gateway-Api-Key": "test-key-123"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == Verdict.QUARANTINED_INCOMPLETE.value
    assert body["skipped_count"] >= 1


def test_sdp_deidentify_mode_skips_fast_path_for_pdfs() -> None:
    cfg = Settings(environment="local", sdp_deidentify_enabled=True)
    pdf = _make_pdf(pages=1, embedded_imgs=1)
    pkg = run_preflight_and_prepare(pdf, content_type="application/pdf", filename="doc.pdf", settings=cfg)
    assert pkg.preflight.fast_path_eligible is False
    assert "sdp_deidentify_rich_doc_skip_guard" in pkg.preflight.escalation_reasons


def test_auth_required_and_payload_over_10mb_rejected() -> None:
    cfg = Settings(environment="local", gateway_api_key="strong-secret")
    mock = FakeModelArmorClient()
    app = create_app(settings=cfg, client_override=mock)

    with TestClient(app) as tc:
        r_unauth = tc.post("/v1/sanitize", content=b"hello world", headers={"Content-Type": "text/plain"})
        assert r_unauth.status_code == 401

        r_big = tc.post(
            "/v1/sanitize",
            content=b"A" * (10 * 1024 * 1024 + 10),
            headers={"Content-Type": "text/plain", "X-Gateway-Api-Key": "strong-secret"},
        )
        assert r_big.status_code == 413


def test_sample_pdfs_preflight_audit() -> None:
    """Verify Pre-Flight Digital Parser cleanly classifies sample PDFs when SAMPLE_PDF_DIR is set."""
    if not CLIENT_DATA_DIR.exists():
        pytest.skip("SAMPLE_PDF_DIR not set or not present")
    cfg = Settings(environment="local")
    pdfs = sorted(CLIENT_DATA_DIR.rglob("*.pdf"))
    assert len(pdfs) >= 10
    fast_count = 0
    custom_count = 0
    for pdf_path in pdfs:
        pkg = run_preflight_and_prepare(
            pdf_path.read_bytes(),
            content_type="application/pdf",
            filename=pdf_path.name,
            settings=cfg,
        )
        assert pkg.preflight.detected_type == "PDF"
        if pkg.preflight.fast_path_eligible:
            fast_count += 1
        else:
            custom_count += 1
    assert (fast_count + custom_count) == len(pdfs)


def test_sliver_image_canvas_padded_for_model_armor() -> None:
    """Extreme aspect-ratio / micro-height strips (e.g. 2320x4 rules) must be padded onto a valid canvas."""
    from armor_gateway.parser import normalize_image_density_aware

    cfg = Settings(environment="local")
    sliver = Image.new("RGB", (2320, 4), color=(10, 40, 120))
    buf = io.BytesIO()
    sliver.save(buf, format="JPEG", quality=90)
    prepared = normalize_image_density_aware(buf.getvalue(), "sliver_0", "embedded", cfg)
    assert len(prepared) == 1
    with Image.open(io.BytesIO(prepared[0].image_bytes)) as out:
        assert out.width == 2320
        assert out.height >= 232  # aspect ratio <= 10:1 and min edge >= 64


def test_repeating_logo_placements_escalate_and_deduplicate() -> None:
    """A 7-page PDF repeating the same logo on every page has 7 placements (> 5 cap) -> Path B with 1 unique scan."""
    cfg = Settings(environment="local")
    logo = Image.new("RGB", (96, 96), color=(15, 90, 180))
    buf = io.BytesIO()
    logo.save(buf, format="PNG")
    logo_bytes = buf.getvalue()

    doc = pymupdf.open()
    for p in range(7):
        page = doc.new_page()
        page.insert_text((72, 72), f"Page {p + 1}: Corporate policy handbook section.")
        page.insert_image(pymupdf.Rect(72, 100, 168, 196), stream=logo_bytes)
    pdf_bytes = doc.tobytes()
    doc.close()

    pkg = run_preflight_and_prepare(pdf_bytes, content_type="application/pdf", filename="repeat.pdf", settings=cfg)
    assert pkg.preflight.fast_path_eligible is False
    assert pkg.preflight.embedded_image_count == 7
    assert pkg.preflight.unique_embedded_images == 1
    assert pkg.deduped_images_saved == 6

