import re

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
