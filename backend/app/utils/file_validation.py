import re
from typing import Tuple, Optional, List

FORBIDDEN_PDF_TOKENS = [
    "/JavaScript",
    "/JS",
    "/Launch",
    "/EmbeddedFiles",
    "/SubmitForm",
    "/OpenAction",
    "/RichMedia",
    "/ImportData",
    "/AA"
]

def sanitize_filename(filename: str) -> str:
    if not filename:
        return "medical_record.pdf"
    normalized = filename.replace("\\", "/").strip()
    name_only = normalized.split("/")[-1].replace("\x00", "")
    name_only = re.sub(r'[\r\n\t]+', '', name_only)
    name_only = re.sub(r'\.\.+', '', name_only).strip()
    if not name_only or name_only.startswith('.'):
        name_only = "medical_record.pdf"
    return name_only[:255]

def decode_pdf_hex_escapes(raw_text: str) -> str:
    def replace_hex(match):
        hex_val = match.group(1)
        try:
            return chr(int(hex_val, 16))
        except Exception:
            return match.group(0)
    return re.sub(r'#([0-9a-fA-F]{2})', replace_hex, raw_text)

def validate_file_magic_bytes(content: bytes) -> Tuple[bool, Optional[str], Optional[str]]:
    if not content or len(content) < 4:
        return False, None, "Invalid file format or header magic bytes. Accepted types: PDF, PNG, JPEG."

    if content.startswith(b"%PDF-"):
        tail = content[-1024:] if len(content) >= 1024 else content
        if b"%%EOF" in tail or b"%EOF" in tail:
            return True, "application/pdf", None
        return False, None, "Invalid PDF: Missing %%EOF marker in end of file."

    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        if len(content) >= 16 and content[12:16] == b"IHDR":
            return True, "image/png", None
        return False, None, "Invalid PNG: Missing valid IHDR header chunk."

    if content.startswith(b"\xff\xd8\xff"):
        return True, "image/jpeg", None

    return False, None, "Invalid file format or header magic bytes. Accepted types: PDF, PNG, JPEG."

def scan_pdf_for_active_content(content: bytes) -> Tuple[bool, List[str]]:
    raw_text = content.decode("latin-1", errors="ignore")
    decoded_text = decode_pdf_hex_escapes(raw_text)

    detected = []
    for token in FORBIDDEN_PDF_TOKENS:
        if token in decoded_text or token in raw_text:
            detected.append(token)

    return len(detected) > 0, detected
