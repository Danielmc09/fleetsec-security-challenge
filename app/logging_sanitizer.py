import logging
import re

EMAIL_PATTERN = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
PHONE_PATTERN = re.compile(r"(?:\+?\d{1,3}[\s-]?)?\b3\d{9}\b|\+\d{10,15}\b")
CEDULA_PATTERN = re.compile(r"(cedula|document_id|cc|dni)\s*[:=]\s*\d{6,12}", re.IGNORECASE)

def sanitize_pii(text: str) -> str:
    redacted = EMAIL_PATTERN.sub("[REDACTED_EMAIL]", text)
    redacted = PHONE_PATTERN.sub("[REDACTED_PHONE]", redacted)
    redacted = CEDULA_PATTERN.sub(r"\1=[REDACTED_ID]", redacted)
    return redacted

class PIISanitizerFilter(logging.Filter):
    """Redacta PII sensible en todos los niveles de log (Ley 1581 / CWE-359)."""

    def filter(self, record: logging.LogRecord) -> bool:
        sanitized_message = sanitize_pii(record.getMessage())
        record.msg = sanitized_message
        record.args = None
        return True
