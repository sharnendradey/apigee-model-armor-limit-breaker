"""Core Two-Path Sanitization Engine (Fast Path + Parallel Fail-Fast Path B + Fail-Closed Aggregator)."""

from __future__ import annotations

import asyncio
import time
import uuid

from armor_gateway.config import Settings
from armor_gateway.model_armor_client import COMPLETED_EXECUTION_STATES, ModelArmorClientProtocol
from armor_gateway.models import (
    FilterFinding,
    PreFlightSummary,
    RoutePath,
    SanitizationReport,
    UnitScanResult,
    Verdict,
)
from armor_gateway.parser import (
    ParsedWorkPackage,
    PreFlightRejectionError,
    populate_custom_preprocess_units,
    run_preflight_and_prepare,
)


class SanitizationEngine:
    """Implements the Judge-Approved v3.0 Apigee <= 10 MB Sanitization Architecture."""

    def __init__(self, settings: Settings, client: ModelArmorClientProtocol) -> None:
        self.settings = settings
        self.client = client

    async def sanitize(
        self,
        raw_bytes: bytes,
        *,
        content_type: str = "",
        filename: str = "uploaded_payload",
        prompt_text: str | None = None,
        correlation_id: str | None = None,
        budget_seconds: float | None = None,
    ) -> SanitizationReport:
        corr_id = correlation_id or str(uuid.uuid4())
        t_start = time.perf_counter()
        deadline = t_start + min(
            self.settings.internal_budget_seconds,
            max(2.0, budget_seconds if budget_seconds is not None else self.settings.internal_budget_seconds),
        )

        # ------------------------------------------------------------------
        # 1. Pre-Flight 6-Point Inspection (< 50 ms)
        # ------------------------------------------------------------------
        t_pf0 = time.perf_counter()
        try:
            pkg = await asyncio.to_thread(
                run_preflight_and_prepare,
                raw_bytes,
                content_type=content_type,
                filename=filename,
                prompt_text=prompt_text,
                settings=self.settings,
            )
        except PreFlightRejectionError as rej:
            elapsed = (time.perf_counter() - t_start) * 1000.0
            verdict = (
                Verdict.BLOCKED
                if rej.code in ("ENCRYPTED_DOCUMENT", "DECOMPRESSION_BOMB", "PIXEL_BOMB", "ZIP_TRAVERSAL")
                else Verdict.QUARANTINED_INCOMPLETE
            )
            return SanitizationReport(
                correlation_id=corr_id,
                filename=filename,
                verdict=verdict,
                route_path=RoutePath.PREFLIGHT_REJECT,
                template_used=self.settings.template_resource,
                reason=f"{rej.code}: {rej.message}",
                preflight_ms=round((time.perf_counter() - t_pf0) * 1000.0, 2),
                total_ms=round(elapsed, 2),
                preflight=PreFlightSummary(
                    detected_type=rej.code,
                    byte_size=len(raw_bytes),
                    is_encrypted=(rej.code == "ENCRYPTED_DOCUMENT"),
                    fast_path_eligible=False,
                    escalation_reasons=[rej.code],
                ),
                metadata={"rejection_code": rej.code, "http_hint": rej.status_code},
            )
        preflight_and_prep_ms = (time.perf_counter() - t_pf0) * 1000.0

        # ------------------------------------------------------------------
        # 2. Path A — Fast Path (1 Direct Multimodal Model Armor Call)
        # ------------------------------------------------------------------
        if pkg.preflight.fast_path_eligible:
            t_ma0 = time.perf_counter()
            remaining = max(1.0, deadline - time.perf_counter())
            per_call_timeout = min(self.settings.per_call_timeout_seconds, remaining)

            fast_results: list[UnitScanResult]
            if pkg.fast_path_byte_data_type is None:
                res = await self.client.sanitize_text("fast_path_text", pkg.extracted_text, per_call_timeout)
                fast_results = [res]
            elif (
                pkg.fast_path_byte_data_type in ("PDF", "WORD_DOCUMENT")
                and self.settings.has_companion_sdp
            ):
                if pkg.preflight.embedded_image_count == 0:
                    res = await self.client.sanitize_bytes(
                        "fast_path_direct",
                        pkg.raw_bytes,
                        pkg.fast_path_byte_data_type,
                        per_call_timeout,
                        use_sdp_template=True,
                    )
                    fast_results = [res]
                else:
                    coros = [
                        self.client.sanitize_bytes(
                            "fast_path_direct",
                            pkg.raw_bytes,
                            pkg.fast_path_byte_data_type,
                            per_call_timeout,
                        )
                    ]
                    if pkg.extracted_text.strip():
                        coros.append(
                            self.client.sanitize_text(
                                "fast_path_sdp_text",
                                pkg.extracted_text,
                                per_call_timeout,
                            )
                        )
                    fast_results = list(await asyncio.gather(*coros))
            else:
                res = await self.client.sanitize_bytes(
                    "fast_path_direct",
                    pkg.raw_bytes,
                    pkg.fast_path_byte_data_type,
                    per_call_timeout,
                )
                fast_results = [res]
            ma_ms = (time.perf_counter() - t_ma0) * 1000.0

            if any(r.match_state == "MATCH_FOUND" for r in fast_results):
                return self._build_report(
                    corr_id=corr_id,
                    filename=filename,
                    pkg=pkg,
                    verdict=Verdict.BLOCKED,
                    route_path=RoutePath.FAST_PATH,
                    reason="Policy violation detected via Fast Path direct Model Armor screening.",
                    unit_results=fast_results,
                    fail_fast=False,
                    preflight_ms=preflight_and_prep_ms,
                    preprocess_ms=0.0,
                    ma_ms=ma_ms,
                    t_start=t_start,
                )

            if all(r.execution_state in COMPLETED_EXECUTION_STATES for r in fast_results):
                return self._build_report(
                    corr_id=corr_id,
                    filename=filename,
                    pkg=pkg,
                    verdict=Verdict.ALLOW,
                    route_path=RoutePath.FAST_PATH,
                    reason="Clean — 100% EXECUTION_SUCCESS via Fast Path.",
                    unit_results=fast_results,
                    fail_fast=False,
                    preflight_ms=preflight_and_prep_ms,
                    preprocess_ms=0.0,
                    ma_ms=ma_ms,
                    t_start=t_start,
                )

            # Resilient fallback: if a <= 4 MB document unexpectedly returns EXECUTION_SKIPPED
            # on Fast Path (e.g. quirky internal PDF structure), fall back to Path B if budget permits!
            if (
                any(r.execution_state == "EXECUTION_SKIPPED" for r in fast_results)
                and pkg.preflight.detected_type in ("PDF", "DOCX", "CSV")
                and (deadline - time.perf_counter()) > 2.5
            ):
                t_prep0 = time.perf_counter()
                await asyncio.to_thread(populate_custom_preprocess_units, pkg, None, None, self.settings)
                prep_ms = (time.perf_counter() - t_prep0) * 1000.0
                return await self._execute_custom_path(
                    corr_id=corr_id,
                    filename=filename,
                    pkg=pkg,
                    route_path=RoutePath.FAST_PATH_FALLBACK_TO_CUSTOM,
                    deadline=deadline,
                    preflight_ms=preflight_and_prep_ms,
                    preprocess_ms=prep_ms,
                    prior_results=fast_results,
                    t_start=t_start,
                )

            # Fail-closed when Fast Path skipped/errored and fallback cannot run
            first_bad = next(
                (r for r in fast_results if r.execution_state not in COMPLETED_EXECUTION_STATES),
                fast_results[0],
            )
            return self._build_report(
                corr_id=corr_id,
                filename=filename,
                pkg=pkg,
                verdict=Verdict.QUARANTINED_INCOMPLETE,
                route_path=RoutePath.FAST_PATH,
                reason=f"Fail-closed: Fast Path returned {first_bad.execution_state} ({first_bad.error or 'incomplete check'}).",
                unit_results=fast_results,
                fail_fast=False,
                preflight_ms=preflight_and_prep_ms,
                preprocess_ms=0.0,
                ma_ms=ma_ms,
                t_start=t_start,
            )

        # ------------------------------------------------------------------
        # 3. Path B — Custom Pre-Processing Engine + Parallel Fail-Fast
        # ------------------------------------------------------------------
        return await self._execute_custom_path(
            corr_id=corr_id,
            filename=filename,
            pkg=pkg,
            route_path=RoutePath.CUSTOM_PREPROCESS,
            deadline=deadline,
            preflight_ms=preflight_and_prep_ms,
            preprocess_ms=0.0,
            prior_results=[],
            t_start=t_start,
        )

    async def _execute_custom_path(
        self,
        *,
        corr_id: str,
        filename: str,
        pkg: ParsedWorkPackage,
        route_path: RoutePath,
        deadline: float,
        preflight_ms: float,
        preprocess_ms: float,
        prior_results: list[UnitScanResult],
        t_start: float,
    ) -> SanitizationReport:
        sem = asyncio.Semaphore(self.settings.max_concurrent_ma_calls)
        t_ma0 = time.perf_counter()

        async def _scan_text(uid: str, txt: str) -> UnitScanResult:
            async with sem:
                rem = deadline - time.perf_counter()
                if rem <= 0.2:
                    return UnitScanResult(
                        unit_id=uid,
                        modality="TEXT",
                        execution_state="TIMEOUT",
                        match_state="UNKNOWN",
                        latency_ms=0.0,
                        error="Internal computation budget exhausted before call started.",
                    )
                return await self.client.sanitize_text(uid, txt, min(self.settings.per_call_timeout_seconds, rem))

        async def _scan_image(uid: str, img_bytes: bytes) -> UnitScanResult:
            async with sem:
                rem = deadline - time.perf_counter()
                if rem <= 0.2:
                    return UnitScanResult(
                        unit_id=uid,
                        modality="IMAGE",
                        execution_state="TIMEOUT",
                        match_state="UNKNOWN",
                        latency_ms=0.0,
                        error="Internal computation budget exhausted before call started.",
                    )
                return await self.client.sanitize_bytes(
                    uid, img_bytes, "IMAGE", min(self.settings.per_call_timeout_seconds, rem)
                )

        tasks: list[asyncio.Task[UnitScanResult]] = []
        for uid, chunk_txt in pkg.text_chunks:
            tasks.append(asyncio.create_task(_scan_text(uid, chunk_txt)))
        for uid, urls_txt in pkg.url_batches:
            tasks.append(asyncio.create_task(_scan_text(uid, urls_txt)))
        for img in pkg.prepared_images:
            tasks.append(asyncio.create_task(_scan_image(img.unit_id, img.image_bytes)))

        if not tasks:
            # Edge case: empty/blank PDF with no extractable text or images
            return self._build_report(
                corr_id=corr_id,
                filename=filename,
                pkg=pkg,
                verdict=Verdict.ALLOW,
                route_path=route_path,
                reason="No inspectable text or images found in payload.",
                unit_results=prior_results,
                fail_fast=False,
                preflight_ms=preflight_ms,
                preprocess_ms=preprocess_ms,
                ma_ms=0.0,
                t_start=t_start,
            )

        completed_results: list[UnitScanResult] = []
        pending: set[asyncio.Task[UnitScanResult]] = set(tasks)
        fail_fast_triggered = False
        budget_exceeded = False

        try:
            while pending:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    budget_exceeded = True
                    break
                done, pending = await asyncio.wait(
                    pending,
                    timeout=remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    budget_exceeded = True
                    break

                for finished in done:
                    try:
                        res = finished.result()
                    except asyncio.CancelledError:
                        continue
                    except Exception as exc:
                        res = UnitScanResult(
                            unit_id="unknown",
                            modality="UNKNOWN",
                            execution_state="ERROR",
                            match_state="UNKNOWN",
                            latency_ms=0.0,
                            error=str(exc),
                        )
                    completed_results.append(res)
                    if res.match_state == "MATCH_FOUND":
                        fail_fast_triggered = True
                        break

                if fail_fast_triggered:
                    break
        finally:
            if pending:
                for p in pending:
                    p.cancel()
                await asyncio.gather(*pending, return_exceptions=True)

        ma_ms = (time.perf_counter() - t_ma0) * 1000.0
        all_results = prior_results + completed_results

        # ------------------------------------------------------------------
        # 4. Strict Fail-Closed Verdict Aggregation
        # ------------------------------------------------------------------
        if any(r.match_state == "MATCH_FOUND" for r in completed_results):
            return self._build_report(
                corr_id=corr_id,
                filename=filename,
                pkg=pkg,
                verdict=Verdict.BLOCKED,
                route_path=route_path,
                reason=(
                    "Policy violation detected across pre-processed chunks/images"
                    + (" (fail-fast cancelled remaining calls)." if fail_fast_triggered and len(completed_results) < len(tasks) else ".")
                ),
                unit_results=all_results,
                fail_fast=fail_fast_triggered,
                preflight_ms=preflight_ms,
                preprocess_ms=preprocess_ms,
                ma_ms=ma_ms,
                t_start=t_start,
            )

        if budget_exceeded:
            return self._build_report(
                corr_id=corr_id,
                filename=filename,
                pkg=pkg,
                verdict=Verdict.QUARANTINED_INCOMPLETE,
                route_path=route_path,
                reason=f"Fail-closed: internal compute budget ({self.settings.internal_budget_seconds:.1f}s) exceeded before all units completed.",
                unit_results=all_results,
                fail_fast=False,
                preflight_ms=preflight_ms,
                preprocess_ms=preprocess_ms,
                ma_ms=ma_ms,
                t_start=t_start,
            )

        incomplete = [r for r in completed_results if r.execution_state not in COMPLETED_EXECUTION_STATES]
        if incomplete:
            first_err = incomplete[0].error or incomplete[0].execution_state
            return self._build_report(
                corr_id=corr_id,
                filename=filename,
                pkg=pkg,
                verdict=Verdict.QUARANTINED_INCOMPLETE,
                route_path=route_path,
                reason=f"Fail-closed: {len(incomplete)}/{len(completed_results)} unit(s) did not complete ({first_err}).",
                unit_results=all_results,
                fail_fast=False,
                preflight_ms=preflight_ms,
                preprocess_ms=preprocess_ms,
                ma_ms=ma_ms,
                t_start=t_start,
            )

        return self._build_report(
            corr_id=corr_id,
            filename=filename,
            pkg=pkg,
            verdict=Verdict.ALLOW,
            route_path=route_path,
            reason=f"Clean — 100% EXECUTION_SUCCESS across all {len(completed_results)} inspected unit(s).",
            unit_results=all_results,
            fail_fast=False,
            preflight_ms=preflight_ms,
            preprocess_ms=preprocess_ms,
            ma_ms=ma_ms,
            t_start=t_start,
        )

    def _build_report(
        self,
        *,
        corr_id: str,
        filename: str,
        pkg: ParsedWorkPackage,
        verdict: Verdict,
        route_path: RoutePath,
        reason: str,
        unit_results: list[UnitScanResult],
        fail_fast: bool,
        preflight_ms: float,
        preprocess_ms: float,
        ma_ms: float,
        t_start: float,
    ) -> SanitizationReport:
        findings: list[FilterFinding] = []
        skipped_count = 0
        metadata: dict[str, object] = {}

        for r in unit_results:
            is_superseded_fast_path = (
                route_path == RoutePath.FAST_PATH_FALLBACK_TO_CUSTOM
                and r.unit_id == "fast_path_direct"
                and verdict in (Verdict.ALLOW, Verdict.BLOCKED)
            )
            if is_superseded_fast_path:
                metadata["fast_path_fallback_reason"] = r.error or r.execution_state
                continue
            if r.execution_state not in COMPLETED_EXECUTION_STATES:
                skipped_count += 1
            for f in r.findings:
                if f.match_state == "MATCH_FOUND" or verdict == Verdict.QUARANTINED_INCOMPLETE:
                    findings.append(f)

        return SanitizationReport(
            correlation_id=corr_id,
            filename=filename,
            verdict=verdict,
            route_path=route_path,
            template_used=self.settings.template_resource,
            reason=reason,
            calls_made=len(unit_results),
            skipped_count=skipped_count,
            deduped_images_saved=pkg.deduped_images_saved,
            text_chunks_created=len(pkg.text_chunks),
            images_prepared=len(pkg.prepared_images),
            fail_fast_triggered=fail_fast,
            preflight_ms=round(preflight_ms, 2),
            preprocess_ms=round(preprocess_ms, 2),
            model_armor_ms=round(ma_ms, 2),
            total_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
            preflight=pkg.preflight,
            findings=findings,
            unit_results=unit_results,
            metadata=metadata,
        )
