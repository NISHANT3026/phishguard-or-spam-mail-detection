"""
app/utils/file_parser.py — PHASE 7 UPGRADE
Improved PDF extraction + OCR support for images.
"""
from __future__ import annotations
import re
from email import policy
from email.parser import BytesParser


def parse_eml(file_path: str) -> tuple[str, str]:
    with open(file_path, "rb") as fp:
        msg = BytesParser(policy=policy.default).parse(fp)
    raw_headers = str(msg)[:4000]
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                body = part.get_content(); break
            if ct == "text/html" and not body:
                html = part.get_content()
                body = re.sub(r"<[^>]+>", " ", html)
                body = re.sub(r"\s+", " ", body).strip()
    else:
        body = msg.get_content()
    return body.strip(), raw_headers


def parse_pdf(file_path: str) -> str:
    """Extract text from PDF using pypdf. Falls back gracefully."""
    try:
        from pypdf import PdfReader
        reader = PdfReader(file_path)
        pages  = []
        for page in reader.pages:
            text = page.extract_text()
            if text:
                pages.append(text.strip())
        result = "\n\n".join(pages)
        if not result.strip():
            return "[PDF appears to be image-based. Try OCR: install pytesseract]"
        return result
    except ImportError:
        return "[pypdf not installed. Run: pip install pypdf]"
    except Exception as exc:
        return f"[PDF parse error: {exc}]"


def parse_image_ocr(file_path: str) -> str:
    """Extract text from image using pytesseract OCR."""
    try:
        from PIL import Image
        import pytesseract
        img    = Image.open(file_path)
        # Pre-process for better OCR accuracy
        img    = img.convert("L")           # grayscale
        result = pytesseract.image_to_string(img, config="--psm 6")
        return result.strip() or "[No text found in image]"
    except ImportError:
        return "[OCR unavailable — install: pip install pytesseract Pillow]"
    except Exception as exc:
        return f"[OCR error: {exc}]"


def parse_file(file_path: str, filename: str) -> tuple[str, str]:
    """
    Auto-detect and parse any supported file.
    Returns (text_content, raw_headers).
    """
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext == "eml":
        return parse_eml(file_path)
    if ext == "pdf":
        return parse_pdf(file_path), ""
    if ext in ("png", "jpg", "jpeg", "bmp", "tiff"):
        return parse_image_ocr(file_path), ""
    return "", ""
