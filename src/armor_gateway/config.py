"""Environment-driven configuration for the Apigee Model Armor Gateway."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    project_id: str = os.getenv("GCP_PROJECT_ID", "your-gcp-project-id")
    model_armor_location: str = os.getenv("MODEL_ARMOR_LOCATION", "us")
    model_armor_template_id: str = os.getenv("MODEL_ARMOR_TEMPLATE_ID", "apigee-multimodal-guard")
    # Optional companion SDP template (e.g. a regional SDP-enabled template when multi-region us SDP is unavailable)
    sdp_template_location: str = os.getenv("MODEL_ARMOR_SDP_LOCATION", "")
    sdp_template_id: str = os.getenv("MODEL_ARMOR_SDP_TEMPLATE_ID", "")
    sdp_deidentify_enabled: bool = _env_bool("MODEL_ARMOR_SDP_DEIDENTIFY_ENABLED", False)

    # Hard Apigee inline payload limit (10 MB) and Model Armor Fast-Path boundaries
    max_payload_bytes: int = int(os.getenv("MAX_PAYLOAD_BYTES", str(10 * 1024 * 1024)))
    fast_path_max_bytes: int = int(os.getenv("FAST_PATH_MAX_BYTES", str(4 * 1024 * 1024)))
    fast_path_min_byte_item: int = 69
    fast_path_max_embedded_images: int = int(os.getenv("FAST_PATH_MAX_EMBEDDED_IMAGES", "5"))
    fast_path_max_tokens: int = int(os.getenv("FAST_PATH_MAX_TOKENS", "60000"))
    fast_path_max_sdp_bytes: int = int(os.getenv("FAST_PATH_MAX_SDP_BYTES", "480000"))
    fast_path_max_urls: int = int(os.getenv("FAST_PATH_MAX_URLS", "256"))

    # Custom Pre-Processing limits (Path B)
    chunk_max_bytes: int = int(os.getenv("CHUNK_MAX_BYTES", "240000"))
    chunk_max_tokens: int = int(os.getenv("CHUNK_MAX_TOKENS", "58000"))
    chunk_overlap_chars: int = int(os.getenv("CHUNK_OVERLAP_CHARS", "2048"))
    url_batch_size: int = int(os.getenv("URL_BATCH_SIZE", "200"))
    max_image_bytes_for_ma: int = int(os.getenv("MAX_IMAGE_BYTES_FOR_MA", str(int(3.8 * 1024 * 1024))))
    photo_target_bytes: int = int(os.getenv("PHOTO_TARGET_BYTES", str(950 * 1024)))
    max_inline_scanned_pages: int = int(os.getenv("MAX_INLINE_SCANNED_PAGES", "20"))

    # Anti-DoS memory & bomb ceilings
    max_extracted_text_bytes: int = int(os.getenv("MAX_EXTRACTED_TEXT_BYTES", str(30 * 1024 * 1024)))
    max_image_pixels: int = int(os.getenv("MAX_IMAGE_PIXELS", "80000000"))
    max_extracted_images: int = int(os.getenv("MAX_EXTRACTED_IMAGES", "60"))

    # Concurrency & layered deadline budget (internal 18s < Apigee 25s timeout)
    max_concurrent_ma_calls: int = int(os.getenv("MAX_CONCURRENT_MA_CALLS", "8"))
    internal_budget_seconds: float = float(os.getenv("INTERNAL_BUDGET_SECONDS", "18.0"))
    per_call_timeout_seconds: float = float(os.getenv("PER_CALL_TIMEOUT_SECONDS", "10.0"))

    # Security & Rate limiting (never hardcode secrets!)
    gateway_api_key: str | None = os.getenv("GATEWAY_API_KEY") or None
    rate_limit_rpm: int = int(os.getenv("RATE_LIMIT_RPM", "180"))
    environment: str = os.getenv("GATEWAY_ENV", "production")

    @property
    def template_resource(self) -> str:
        return (
            f"projects/{self.project_id}/locations/{self.model_armor_location}"
            f"/templates/{self.model_armor_template_id}"
        )

    @property
    def model_armor_endpoint(self) -> str:
        return (
            f"https://modelarmor.{self.model_armor_location}.rep.googleapis.com"
            f"/v1/{self.template_resource}:sanitizeUserPrompt"
        )

    @property
    def has_companion_sdp(self) -> bool:
        return bool(self.sdp_template_location and self.sdp_template_id)

    @property
    def sdp_template_resource(self) -> str:
        if not self.has_companion_sdp:
            return self.template_resource
        return (
            f"projects/{self.project_id}/locations/{self.sdp_template_location}"
            f"/templates/{self.sdp_template_id}"
        )

    @property
    def sdp_model_armor_endpoint(self) -> str:
        if not self.has_companion_sdp:
            return self.model_armor_endpoint
        return (
            f"https://modelarmor.{self.sdp_template_location}.rep.googleapis.com"
            f"/v1/{self.sdp_template_resource}:sanitizeUserPrompt"
        )


def get_settings() -> Settings:
    return Settings()
