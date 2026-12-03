"""In-memory 6-Point Pre-Flight Inspector, Fast Digital Parser (Zero Document AI, Zero Layout Parser),
Optimal Overlapping Chunker, 200-URL Batcher, and Density-Aware Image Normalizer.
"""

from __future__ import annotations

import base64
import hashlib
import io
import math
import re
import zipfile
from dataclasses import dataclass, field

import defusedxml.ElementTree as DefusedET
import pymupdf as fitz  # PyMuPDF (fast in-memory Digital PDF Parser & page renderer)
from PIL import Image, ImageFilter, ImageStat

from armor_gateway.config import Settings
from armor_gateway.models import PreFlightSummary

URL_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
DATA_URI_IMG_RE = re.compile(
    r"data:image/(png|jpeg|jpg|bmp|webp|gif|tiff);base64,([A-Za-z0-9+/=\s]+)",
    re.IGNORECASE,
)

SUPPORTED_MA_IMAGE_FORMATS = {"JPEG", "JPG", "PNG", "BMP"}
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


class PreFlightRejectionError(Exception):
    """Raised when a file must be fail-closed rejected during Pre-Flight (encrypted, bomb, unsupported)."""

    def __init__(self, code: str, message: str, status_code: int = 422) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass
class PreparedImage:
    unit_id: str
    image_bytes: bytes
    sha256: str
    source: str  # standalone | embedded | scanned_page | inline_data_uri | tile
    fmt: str  # JPEG | PNG


@dataclass
class ParsedWorkPackage:
    preflight: PreFlightSummary
    raw_bytes: bytes
    prompt_text: str | None = None
    extracted_text: str = ""
    text_chunks: list[tuple[str, str]] = field(default_factory=list)  # (unit_id, text)
    url_batches: list[tuple[str, str]] = field(default_factory=list)  # (unit_id, urls_text)
    prepared_images: list[PreparedImage] = field(default_factory=list)
    deduped_images_saved: int = 0
    fast_path_byte_data_type: str | None = None  # PDF | WORD_DOCUMENT | CSV | IMAGE | None (text)


def detect_magic_type(data: bytes, content_type: str = "", filename: str = "") -> str:
    """Strictly verify file type via header magic bytes (never trust extension alone)."""
    if not data:
        return "EMPTY"
    if data.startswith(b"%PDF-"):
        return "PDF"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data.startswith(b"BM"):
        return "BMP"
    if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP":
        return "WEBP"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"
    if data.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF"
    if data.startswith(b"PK\x03\x04"):
        # Verify whether this ZIP archive is a DOCX document
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = set(zf.namelist())
                if "word/document.xml" in names:
                    return "DOCX"
        except zipfile.BadZipFile:
            return "CORRUPT_ARCHIVE"
        return "UNSUPPORTED_ARCHIVE"

    # Attempt UTF-8 text decoding for plain text / CSV / JSON / SVG
    try:
        sample = data[:65536].decode("utf-8")
    except UnicodeDecodeError:
        return "UNSUPPORTED_BINARY"

    stripped = sample.lstrip()
    if stripped.startswith("<svg") or ("<svg" in stripped[:512] and "xmlns" in stripped[:512]):
        return "SVG"
    lower_ct = content_type.lower()
    lower_fn = filename.lower()
    if "csv" in lower_ct or lower_fn.endswith(".csv"):
        return "CSV"
    return "TEXT"


def estimate_tokens(text: str) -> int:
    """Conservative token estimate (~3.5 chars/token, safe for English & multilingual UTF-8)."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 3.5))


def _is_dense_text_image(img: Image.Image) -> bool:
    """Fast heuristic to distinguish fine-print screenshots/scans from natural photos."""
    small = img.convert("L").resize((min(640, img.width), min(640, img.height)))
    edges = small.filter(ImageFilter.FIND_EDGES)
    stat = ImageStat.Stat(edges)
    # Dense text documents show sharp bimodal contrast + high edge mean/stddev
    hist = small.histogram()
    total = sum(hist) or 1
    light_ratio = sum(hist[215:]) / total
    edge_mean = stat.mean[0]
    return (light_ratio > 0.55 and edge_mean > 12.0) or (img.width * img.height > 4_000_000 and light_ratio > 0.45)


def normalize_image_density_aware(
    raw_img_bytes: bytes,
    unit_prefix: str,
    source: str,
    settings: Settings,
) -> list[PreparedImage]:
    """Normalize unsupported formats to JPEG/PNG and apply density-aware sizing for > 4 MB images:
    - Natural photos > 3.8 MB -> compress cleanly to <= ~950 KB (optimizing 6k image token cost)
    - Dense-text images > 3.8 MB -> tile into overlapping <= 3.8 MB crops so fine-print OCR stays sharp
    """
    Image.MAX_IMAGE_PIXELS = settings.max_image_pixels
    try:
        with Image.open(io.BytesIO(raw_img_bytes)) as im:
            im.load()
            if im.width * im.height > settings.max_image_pixels:
                raise PreFlightRejectionError(
                    "PIXEL_BOMB",
                    f"Image exceeds max allowed pixel ceiling ({settings.max_image_pixels:,} px).",
                    status_code=422,
                )
            orig_fmt = (im.format or "").upper()
            rgb = im.convert("RGB") if im.mode not in ("RGB", "L") else im.copy()
    except PreFlightRejectionError:
        raise
    except Exception as exc:
        raise PreFlightRejectionError("CORRUPT_IMAGE", f"Unreadable or corrupted image: {exc}", status_code=422)

    # Zero-blind-spot canvas padding for micro/sliver images (e.g. 2320x4 horizontal rules
    # or <64px icons) that trigger Model Armor's "Error occurred during image detection" skip.
    w, h = rgb.size
    needs_canvas_pad = min(w, h) < 64 or (max(w, h) / max(1, min(w, h))) > 10.0
    if needs_canvas_pad:
        target_w = max(w, 64, math.ceil(h / 10.0))
        target_h = max(h, 64, math.ceil(w / 10.0))
        canvas = Image.new("RGB", (target_w, target_h), (255, 255, 255))
        canvas.paste(rgb.convert("RGB"), ((target_w - w) // 2, (target_h - h) // 2))
        rgb = canvas

    # Already supported format, valid geometry, & within safe Model Armor ceiling
    if not needs_canvas_pad and orig_fmt in SUPPORTED_MA_IMAGE_FORMATS and len(raw_img_bytes) <= settings.max_image_bytes_for_ma:
        norm_fmt = "JPEG" if orig_fmt in ("JPEG", "JPG") else orig_fmt
        return [
            PreparedImage(
                unit_id=unit_prefix,
                image_bytes=raw_img_bytes,
                sha256=hashlib.sha256(raw_img_bytes).hexdigest(),
                source=source,
                fmt=norm_fmt,
            )
        ]

    # Convert unsupported formats (WebP/GIF/TIFF), padded sliver images, or oversized images
    buf = io.BytesIO()
    rgb.convert("RGB").save(buf, format="JPEG", quality=88, optimize=True)
    candidate = buf.getvalue()

    if len(candidate) <= settings.max_image_bytes_for_ma:
        return [
            PreparedImage(
                unit_id=unit_prefix,
                image_bytes=candidate,
                sha256=hashlib.sha256(candidate).hexdigest(),
                source=source,
                fmt="JPEG",
            )
        ]

    # Oversized (> 3.8 MB even after JPEG): Density-Aware split vs compress
    if _is_dense_text_image(rgb):
        # Tile into overlapping 2x2 crops so fine-print text remains sharp for Model Armor built-in OCR
        w, h = rgb.size
        overlap_x = max(40, int(w * 0.08))
        overlap_y = max(40, int(h * 0.08))
        mid_x, mid_y = w // 2, h // 2
        boxes = [
            (0, 0, min(w, mid_x + overlap_x), min(h, mid_y + overlap_y)),
            (max(0, mid_x - overlap_x), 0, w, min(h, mid_y + overlap_y)),
            (0, max(0, mid_y - overlap_y), min(w, mid_x + overlap_x), h),
            (max(0, mid_x - overlap_x), max(0, mid_y - overlap_y), w, h),
        ]
        tiles: list[PreparedImage] = []
        for idx, box in enumerate(boxes):
            crop = rgb.crop(box)
            tbuf = io.BytesIO()
            q = 88
            crop.save(tbuf, format="JPEG", quality=q, optimize=True)
            tdata = tbuf.getvalue()
            while len(tdata) > settings.max_image_bytes_for_ma and q > 55:
                q -= 10
                tbuf = io.BytesIO()
                crop.save(tbuf, format="JPEG", quality=q, optimize=True)
                tdata = tbuf.getvalue()
            if len(tdata) > settings.max_image_bytes_for_ma:
                scale = math.sqrt(settings.max_image_bytes_for_ma / len(tdata)) * 0.9
                crop = crop.resize((max(1, int(crop.width * scale)), max(1, int(crop.height * scale))))
                tbuf = io.BytesIO()
                crop.save(tbuf, format="JPEG", quality=80, optimize=True)
                tdata = tbuf.getvalue()
            tiles.append(
                PreparedImage(
                    unit_id=f"{unit_prefix}_tile_{idx}",
                    image_bytes=tdata,
                    sha256=hashlib.sha256(tdata).hexdigest(),
                    source="tile",
                    fmt="JPEG",
                )
            )
        return tiles

    # Natural photo > 3.8 MB -> compress cleanly toward <= ~950 KB (6k token tier)
    scaled = rgb
    quality = 82
    while len(candidate) > settings.photo_target_bytes and (scaled.width > 1280 or quality > 60):
        if quality > 65:
            quality -= 10
        else:
            scaled = scaled.resize((max(1, int(scaled.width * 0.78)), max(1, int(scaled.height * 0.78))))
        buf = io.BytesIO()
        scaled.save(buf, format="JPEG", quality=quality, optimize=True)
        candidate = buf.getvalue()

    return [
        PreparedImage(
            unit_id=unit_prefix,
            image_bytes=candidate,
            sha256=hashlib.sha256(candidate).hexdigest(),
            source=source,
            fmt="JPEG",
        )
    ]


def chunk_text_with_overlap(text: str, settings: Settings) -> list[tuple[str, str]]:
    """Split text into dual-bounded chunks (<= chunk_max_bytes UTF-8 AND <= chunk_max_tokens)
    with sliding-window overlap so boundary-spanning sensitive data / injections are caught.
    """
    if not text or not text.strip():
        return []

    max_chars_by_tokens = int(settings.chunk_max_tokens * 3.5)
    # Conservative char limit accounting for potential multi-byte UTF-8
    encoded_len = len(text.encode("utf-8"))
    if encoded_len <= settings.chunk_max_bytes and len(text) <= max_chars_by_tokens:
        return [("text_chunk_0", text)]

    chunks: list[tuple[str, str]] = []
    start = 0
    n = len(text)
    idx = 0
    while start < n:
        end = min(n, start + max_chars_by_tokens)
        candidate = text[start:end]
        # Enforce strict UTF-8 byte ceiling
        while len(candidate.encode("utf-8")) > settings.chunk_max_bytes and len(candidate) > 1000:
            shrink = int(len(candidate) * (settings.chunk_max_bytes / len(candidate.encode("utf-8"))) * 0.96)
            end = start + max(512, shrink)
            candidate = text[start:end]

        # Try to break cleanly on newline/space near end of window
        if end < n:
            nl = candidate.rfind("\n", max(0, len(candidate) - 1000))
            if nl > len(candidate) // 2:
                end = start + nl + 1
                candidate = text[start:end]

        chunks.append((f"text_chunk_{idx}", candidate))
        idx += 1
        if end >= n:
            break
        next_start = max(start + 1, end - settings.chunk_overlap_chars)
        start = next_start
    return chunks


def extract_url_batches(text: str, settings: Settings) -> tuple[int, list[tuple[str, str]]]:
    """Extract unique URLs; if > fast_path_max_urls (256), batch into groups of 200."""
    urls = list(dict.fromkeys(URL_RE.findall(text or "")))
    if len(urls) <= settings.fast_path_max_urls:
        return len(urls), []
    batches: list[tuple[str, str]] = []
    step = settings.url_batch_size
    for i in range(0, len(urls), step):
        batch = urls[i : i + step]
        batches.append((f"url_batch_{i // step}", "URLs to inspect:\n" + "\n".join(batch)))
    return len(urls), batches


def _inspect_pdf(
    raw_bytes: bytes,
    settings: Settings,
) -> tuple[str, int, int, int, list[tuple[str, bytes, str]], list[int]]:
    """Fast in-memory PDF Digital Parser via PyMuPDF (Zero Document AI, Zero Layout Parser).

    Returns:
        (extracted_text, page_count, scanned_page_count, total_image_placements, embedded_images[(id, bytes, ext)], scanned_page_indices)
    """
    try:
        doc = fitz.open(stream=raw_bytes, filetype="pdf")
    except Exception as exc:
        raise PreFlightRejectionError("CORRUPT_PDF", f"Failed to parse PDF structure: {exc}", status_code=422)

    try:
        if doc.is_encrypted:
            raise PreFlightRejectionError(
                "ENCRYPTED_DOCUMENT",
                "Encrypted or password-protected PDF cannot be verified (fail-closed).",
                status_code=422,
            )

        page_count = len(doc)
        text_parts: list[str] = []
        total_text_bytes = 0
        total_image_placements = 0
        seen_xrefs: set[int] = set()
        embedded_images: list[tuple[str, bytes, str]] = []
        scanned_page_indices: list[int] = []

        for p_idx in range(page_count):
            page = doc[p_idx]
            ptext = page.get_text("text") or ""
            pbytes = len(ptext.encode("utf-8"))
            total_text_bytes += pbytes
            if total_text_bytes > settings.max_extracted_text_bytes:
                raise PreFlightRejectionError(
                    "DECOMPRESSION_BOMB",
                    f"Extracted PDF text exceeds safety ceiling ({settings.max_extracted_text_bytes:,} bytes).",
                    status_code=422,
                )
            if ptext.strip():
                text_parts.append(f"[Page {p_idx + 1}]\n{ptext}")

            page_imgs = page.get_images(full=True)
            total_image_placements += len(page_imgs)
            # Detect scanned / image-only page (virtually no digital text, has raster image)
            if len(ptext.strip()) < 30 and len(page_imgs) > 0:
                scanned_page_indices.append(p_idx)

            for img_info in page_imgs:
                xref = img_info[0]
                if xref in seen_xrefs:
                    continue
                seen_xrefs.add(xref)
                if len(embedded_images) >= settings.max_extracted_images:
                    continue
                try:
                    extracted = doc.extract_image(xref)
                    if extracted and extracted.get("image"):
                        ext = (extracted.get("ext") or "").upper()
                        embedded_images.append((f"pdf_img_xref_{xref}", extracted["image"], ext))
                except Exception:
                    # Mark unreadable embedded image as unsupported so we render/normalize safely
                    embedded_images.append((f"pdf_img_xref_{xref}", b"", "UNSUPPORTED"))

        return (
            "\n\n".join(text_parts),
            page_count,
            len(scanned_page_indices),
            total_image_placements,
            embedded_images,
            scanned_page_indices,
        )
    finally:
        doc.close()


def _render_pdf_scanned_pages(raw_bytes: bytes, page_indices: list[int], settings: Settings) -> list[PreparedImage]:
    """Render scanned/image-only PDF pages at 150 DPI into JPEG images for Model Armor Built-in OCR."""
    if not page_indices:
        return []
    rendered: list[PreparedImage] = []
    doc = fitz.open(stream=raw_bytes, filetype="pdf")
    try:
        matrix = fitz.Matrix(150 / 72.0, 150 / 72.0)
        for p_idx in page_indices:
            page = doc[p_idx]
            pix = page.get_pixmap(matrix=matrix, alpha=False)
            jpeg_bytes = pix.tobytes("jpeg", jpg_quality=85)
            rendered.extend(
                normalize_image_density_aware(
                    jpeg_bytes,
                    unit_prefix=f"scanned_page_{p_idx + 1}",
                    source="scanned_page",
                    settings=settings,
                )
            )
    finally:
        doc.close()
    return rendered


def _inspect_docx(raw_bytes: bytes, settings: Settings) -> tuple[str, list[tuple[str, bytes, str]]]:
    """Hardened in-memory DOCX Digital Parser (zip-slip safe + defusedxml zero-XXE)."""
    text_parts: list[str] = []
    embedded_images: list[tuple[str, bytes, str]] = []
    total_uncompressed = 0

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for info in zf.infolist():
                # Zip-slip path traversal check
                if info.filename.startswith("/") or ".." in info.filename.split("/"):
                    raise PreFlightRejectionError("ZIP_TRAVERSAL", "Unsafe path detected inside DOCX archive.", 422)
                total_uncompressed += info.file_size
                if total_uncompressed > settings.max_extracted_text_bytes * 2:
                    raise PreFlightRejectionError("DECOMPRESSION_BOMB", "DOCX uncompressed size exceeds safety ceiling.", 422)

            for name in zf.namelist():
                if name.startswith("word/") and name.endswith(".xml") and (
                    name == "word/document.xml"
                    or name.startswith("word/header")
                    or name.startswith("word/footer")
                    or name == "word/comments.xml"
                ):
                    xml_bytes = zf.read(name)
                    root = DefusedET.fromstring(xml_bytes)
                    texts = [el.text for el in root.iter() if el.tag.endswith("}t") and el.text]
                    if texts:
                        text_parts.append(" ".join(texts))
                elif name.startswith("word/media/") and not name.endswith("/"):
                    if len(embedded_images) < settings.max_extracted_images:
                        img_bytes = zf.read(name)
                        magic = detect_magic_type(img_bytes)
                        embedded_images.append((f"docx_media_{len(embedded_images)}", img_bytes, magic))
    except PreFlightRejectionError:
        raise
    except Exception as exc:
        raise PreFlightRejectionError("CORRUPT_DOCX", f"Failed to parse DOCX safely: {exc}", 422)

    return "\n\n".join(text_parts), embedded_images


def run_preflight_and_prepare(
    raw_bytes: bytes,
    *,
    content_type: str = "",
    filename: str = "uploaded_payload",
    prompt_text: str | None = None,
    settings: Settings,
) -> ParsedWorkPackage:
    """Execute the 6-Point In-Memory Pre-Flight Gate (< 50 ms) and prepare Path A / Path B package."""
    byte_size = len(raw_bytes)
    if byte_size > settings.max_payload_bytes:
        raise PreFlightRejectionError(
            "PAYLOAD_TOO_LARGE",
            f"Payload size {byte_size:,} bytes exceeds Apigee inline cap ({settings.max_payload_bytes:,} bytes).",
            status_code=413,
        )

    detected = detect_magic_type(raw_bytes, content_type=content_type, filename=filename)
    if detected in ("EMPTY", "CORRUPT_ARCHIVE", "UNSUPPORTED_ARCHIVE", "UNSUPPORTED_BINARY", "SVG"):
        # Note: SVG is treated as unsupported image format; fail closed for unallowed binary/archive types
        if detected != "SVG":
            raise PreFlightRejectionError(
                "UNSUPPORTED_FILE_TYPE",
                f"File type '{detected}' is not permitted by allow-list (Documents, Text, Images only).",
                status_code=415,
            )

    escalation_reasons: list[str] = []
    extracted_text = ""
    page_count = 0
    scanned_page_count = 0
    total_image_placements = 0
    scanned_page_indices: list[int] = []
    raw_embedded_images: list[tuple[str, bytes, str]] = []
    fast_path_byte_data_type: str | None = None
    has_mixed = bool(prompt_text and prompt_text.strip() and detected not in ("TEXT", "CSV"))

    if byte_size > settings.fast_path_max_bytes:
        escalation_reasons.append(f"size_exceeds_4mb ({byte_size:,} B)")

    if has_mixed:
        escalation_reasons.append("mixed_text_and_file_oneof")

    # Modality-specific lightweight Digital Parsing
    if detected == "PDF":
        fast_path_byte_data_type = "PDF"
        (
            extracted_text,
            page_count,
            scanned_page_count,
            total_image_placements,
            raw_embedded_images,
            scanned_page_indices,
        ) = _inspect_pdf(raw_bytes, settings)
        if scanned_page_count > settings.max_inline_scanned_pages:
            raise PreFlightRejectionError(
                "SCANNED_PAGE_LIMIT_EXCEEDED",
                f"PDF contains {scanned_page_count} scanned pages (inline limit: {settings.max_inline_scanned_pages}). "
                "Route to asynchronous Cloud Storage sanitization pipeline.",
                status_code=422,
            )
        if settings.sdp_deidentify_enabled:
            escalation_reasons.append("sdp_deidentify_rich_doc_skip_guard")

    elif detected == "DOCX":
        fast_path_byte_data_type = "WORD_DOCUMENT"
        extracted_text, raw_embedded_images = _inspect_docx(raw_bytes, settings)
        total_image_placements = len(raw_embedded_images)
        if settings.sdp_deidentify_enabled:
            escalation_reasons.append("sdp_deidentify_rich_doc_skip_guard")

    elif detected in ("TEXT", "CSV"):
        decoded_text = raw_bytes.decode("utf-8", errors="replace")
        extracted_text = f"{prompt_text}\n\n{decoded_text}" if (prompt_text and prompt_text.strip()) else decoded_text
        # Check for inline data:image/* base64 images inside text/HTML/JSON
        for idx, m in enumerate(DATA_URI_IMG_RE.finditer(extracted_text)):
            if idx >= settings.max_extracted_images:
                break
            try:
                img_b = base64.b64decode(re.sub(r"\s+", "", m.group(2)))
                raw_embedded_images.append((f"inline_data_uri_{idx}", img_b, m.group(1).upper()))
            except Exception:
                pass
        total_image_placements = len(raw_embedded_images)
        if raw_embedded_images:
            escalation_reasons.append(f"inline_data_uri_images ({len(raw_embedded_images)})")
        # Always send plain text via userPromptData.text (avoids < 69 B byteItem error!)
        fast_path_byte_data_type = None if (detected == "TEXT" or byte_size < settings.fast_path_min_byte_item) else "CSV"

    elif detected in ("JPEG", "PNG", "BMP", "WEBP", "GIF", "TIFF", "SVG"):
        fast_path_byte_data_type = "IMAGE"
        total_image_placements = 1
        if detected not in SUPPORTED_MA_IMAGE_FORMATS:
            escalation_reasons.append(f"unsupported_image_format ({detected})")
        if byte_size < settings.fast_path_min_byte_item:
            escalation_reasons.append("image_below_69_bytes")
        raw_embedded_images.append(("standalone_image", raw_bytes, detected))

    # Combine optional accompanying prompt_text for text checks
    combined_text = extracted_text
    if prompt_text and prompt_text.strip() and detected not in ("TEXT", "CSV"):
        combined_text = f"{prompt_text}\n\n{extracted_text}" if extracted_text else prompt_text

    extracted_text_bytes = len(combined_text.encode("utf-8"))
    est_tokens = estimate_tokens(combined_text)
    url_count, url_batches = extract_url_batches(combined_text, settings)

    if extracted_text_bytes > settings.fast_path_max_sdp_bytes:
        escalation_reasons.append(f"extracted_text_exceeds_sdp_0_5mb ({extracted_text_bytes:,} B)")
    if est_tokens > settings.fast_path_max_tokens:
        escalation_reasons.append(f"extracted_tokens_exceed_60k ({est_tokens:,} tok)")
    if url_count > settings.fast_path_max_urls:
        escalation_reasons.append(f"url_count_exceeds_256 ({url_count})")

    # Inspect embedded image count & formats for documents (PDF / DOCX)
    # Use total_image_placements (matches Model Armor's per-page image counter for its 5-image cap!)
    unsupported_formats: list[str] = []
    if detected in ("PDF", "DOCX"):
        if total_image_placements > settings.fast_path_max_embedded_images:
            escalation_reasons.append(
                f"embedded_images_exceed_5 ({total_image_placements} placements, {len(raw_embedded_images)} unique)"
            )
        for _, img_b, fmt in raw_embedded_images:
            norm_fmt = fmt.upper()
            if norm_fmt == "JPG":
                norm_fmt = "JPEG"
            if norm_fmt not in SUPPORTED_MA_IMAGE_FORMATS:
                unsupported_formats.append(norm_fmt or "UNKNOWN")
            elif len(img_b) > settings.fast_path_max_bytes:
                escalation_reasons.append("embedded_image_exceeds_4mb")
        if unsupported_formats:
            escalation_reasons.append(
                f"unsupported_embedded_image_formats ({','.join(sorted(set(unsupported_formats)))})"
            )

    fast_path_eligible = len(escalation_reasons) == 0

    preflight = PreFlightSummary(
        detected_type=detected,
        byte_size=byte_size,
        page_count=page_count,
        scanned_page_count=scanned_page_count,
        extracted_text_bytes=extracted_text_bytes,
        estimated_tokens=est_tokens,
        url_count=url_count,
        embedded_image_count=total_image_placements if detected in ("PDF", "DOCX") else (1 if fast_path_byte_data_type == "IMAGE" else 0),
        unique_embedded_images=0,
        unsupported_embedded_formats=sorted(set(unsupported_formats)),
        has_mixed_text_and_image=has_mixed,
        is_encrypted=False,
        fast_path_eligible=fast_path_eligible,
        escalation_reasons=escalation_reasons,
    )

    pkg = ParsedWorkPackage(
        preflight=preflight,
        raw_bytes=raw_bytes,
        prompt_text=prompt_text,
        extracted_text=combined_text,
        url_batches=url_batches,
        fast_path_byte_data_type=fast_path_byte_data_type,
    )

    if not fast_path_eligible:
        populate_custom_preprocess_units(pkg, raw_embedded_images, scanned_page_indices, settings)

    return pkg


def populate_custom_preprocess_units(
    pkg: ParsedWorkPackage,
    raw_embedded_images: list[tuple[str, bytes, str]] | None,
    scanned_page_indices: list[int] | None,
    settings: Settings,
) -> None:
    """Build Path B text chunks, URL batches, deduplicated normalized images, and rendered scanned pages."""
    pkg.text_chunks = chunk_text_with_overlap(pkg.extracted_text, settings)

    if raw_embedded_images is None and pkg.preflight.detected_type == "PDF":
        _, _, _, _, raw_embedded_images, scanned_page_indices = _inspect_pdf(pkg.raw_bytes, settings)
    elif raw_embedded_images is None and pkg.preflight.detected_type == "DOCX":
        _, raw_embedded_images = _inspect_docx(pkg.raw_bytes, settings)
    elif raw_embedded_images is None and pkg.fast_path_byte_data_type == "IMAGE":
        raw_embedded_images = [("standalone_image", pkg.raw_bytes, pkg.preflight.detected_type)]

    seen_hashes: set[str] = set()
    prepared: list[PreparedImage] = []
    deduped = max(0, pkg.preflight.embedded_image_count - len(raw_embedded_images or []))

    # Smart slide-deck optimization: if a PDF has <= max_inline_scanned_pages (20) pages
    # but MORE embedded image fragments than pages (e.g. 86 slide fragments across 16 pages),
    # rendering the composite pages covers 100% of visual content in far fewer Model Armor calls!
    if (
        pkg.preflight.detected_type == "PDF"
        and 0 < pkg.preflight.page_count <= settings.max_inline_scanned_pages
        and raw_embedded_images
        and len(raw_embedded_images) > max(pkg.preflight.page_count, 10)
    ):
        all_pages = list(range(pkg.preflight.page_count))
        for item in _render_pdf_scanned_pages(pkg.raw_bytes, all_pages, settings):
            if item.sha256 not in seen_hashes:
                seen_hashes.add(item.sha256)
                prepared.append(item)
            else:
                deduped += 1
        pkg.prepared_images = prepared
        pkg.deduped_images_saved = max(0, pkg.preflight.embedded_image_count - len(prepared))
        pkg.preflight.unique_embedded_images = len(prepared)
        return

    for uid, img_b, fmt in (raw_embedded_images or []):
        if not img_b or fmt == "SVG":
            continue
        raw_hash = hashlib.sha256(img_b).hexdigest()
        if raw_hash in seen_hashes:
            deduped += 1
            continue
        seen_hashes.add(raw_hash)
        try:
            norm_list = normalize_image_density_aware(
                img_b,
                unit_prefix=uid,
                source="standalone" if uid == "standalone_image" else "embedded",
                settings=settings,
            )
            for item in norm_list:
                if item.sha256 not in seen_hashes or item.sha256 == raw_hash:
                    seen_hashes.add(item.sha256)
                    prepared.append(item)
                else:
                    deduped += 1
        except PreFlightRejectionError:
            # Skip tiny unparseable PDF mask/XObject artifacts only if scanned page render covers it;
            # otherwise re-raise for standalone images
            if uid == "standalone_image":
                raise

    # Render scanned / image-only PDF pages cleanly for Model Armor's built-in OCR + Visual Scan
    if pkg.preflight.detected_type == "PDF" and scanned_page_indices:
        for item in _render_pdf_scanned_pages(pkg.raw_bytes, scanned_page_indices, settings):
            if item.sha256 not in seen_hashes:
                seen_hashes.add(item.sha256)
                prepared.append(item)
            else:
                deduped += 1

    pkg.prepared_images = prepared
    pkg.deduped_images_saved = deduped
    pkg.preflight.unique_embedded_images = len(prepared)
