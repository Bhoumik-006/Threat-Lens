import re
from urllib.parse import urlsplit, urlunsplit

from app.models import NormalizedIOC, ThreatType


def canonical_indicator(indicator: str, indicator_type: str) -> str:
    value = indicator.strip()
    if indicator_type in {"domain", "hash", "ip"}:
        return value.lower().rstrip(".")
    if indicator_type == "url":
        parts = urlsplit(value)
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), parts.query, ""))
    return value


def infer_threat_type(ioc: NormalizedIOC) -> ThreatType:
    if ioc.threat_type != "unknown":
        return ioc.threat_type
    text = str(ioc.raw_data).lower()
    if re.search(r"phish|credential|scam", text):
        return "phishing"
    if re.search(r"c2|command.and.control|botnet|beacon", text):
        return "c2"
    if re.search(r"malware|ransom|trojan|payload", text):
        return "malware"
    return "unknown"