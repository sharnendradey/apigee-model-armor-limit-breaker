"""Pydantic models for Pre-Flight inspection, Model Armor results, and API verdicts."""

from __future__ import annotations

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    REDACTED = "REDACTED"
    BLOCKED = "BLOCKED"
    QUARANTINED_INCOMPLETE = "QUARANTINED_INCOMPLETE"


class RoutePath(str, Enum):
    FAST_PATH = "FAST_PATH"
    CUSTOM_PREPROCESS = "CUSTOM_PREPROCESS"
    FAST_PATH_FALLBACK_TO_CUSTOM = "FAST_PATH_FALLBACK_TO_CUSTOM"
    PREFLIGHT_REJECT = "PREFLIGHT_REJECT"


class PreFlightSummary(BaseModel):
    detected_type: str
    byte_size: int
    page_count: int = 0
    scanned_page_count: int = 0
    extracted_text_bytes: int = 0
    estimated_tokens: int = 0
    url_count: int = 0
    embedded_image_count: int = 0
    unique_embedded_images: int = 0
    unsupported_embedded_formats: list[str] = Field(default_factory=list)
    has_mixed_text_and_image: bool = False
    is_encrypted: bool = False
    fast_path_eligible: bool = False
    escalation_reasons: list[str] = Field(default_factory=list)


class FilterFinding(BaseModel):
    filter_name: str
    match_state: str
    execution_state: str
    detail: str = ""


class UnitScanResult(BaseModel):
    unit_id: str
    modality: str  # TEXT | IMAGE | PDF | WORD_DOCUMENT | CSV | URL_BATCH
    execution_state: str  # EXECUTION_FINISHED | EXECUTION_SKIPPED | ERROR | TIMEOUT
    match_state: str  # NO_MATCH_FOUND | MATCH_FOUND | UNKNOWN
    latency_ms: float
    findings: list[FilterFinding] = Field(default_factory=list)
    error: str | None = None


class SanitizationReport(BaseModel):
    correlation_id: str
    filename: str
    verdict: Verdict
    route_path: RoutePath
    template_used: str
    reason: str
    calls_made: int = 0
    skipped_count: int = 0
    deduped_images_saved: int = 0
    text_chunks_created: int = 0
    images_prepared: int = 0
    fail_fast_triggered: bool = False
    preflight_ms: float = 0.0
    preprocess_ms: float = 0.0
    model_armor_ms: float = 0.0
    total_ms: float = 0.0
    preflight: PreFlightSummary
    findings: list[FilterFinding] = Field(default_factory=list)
    unit_results: list[UnitScanResult] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
