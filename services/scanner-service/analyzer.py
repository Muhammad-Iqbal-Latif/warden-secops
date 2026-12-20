import hashlib
import re

KNOWN_MALICIOUS_IPS = {
    "198.51.100.66": "Known C2 Beaconing Node (TEST-NET-2)",
    "203.0.113.99": "Credential Harvesting Proxy (TEST-NET-3)",
    "192.0.2.44": "Automated SSH Exploit Scanner (TEST-NET-1)",
    "185.220.101.45": "High-Risk Anonymizing Exit Relay",
}

KNOWN_MALICIOUS_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR Standard Anti-Malware Test Signature (SHA-256)",
    "44d88612fea8a8f36de82e1278abb02f": "EICAR Standard Anti-Malware Test Signature (MD5)",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "Zero-Byte Suspicious Dropper Stub",
}

KNOWN_MALICIOUS_DOMAINS = {
    "c2-dropper.example",
    "evil-beacon.test",
    "exfil-relay.invalid",
    "phish-vault.example",
}

PAYLOAD_SIGNATURES = [
    ("SQLI-001", "SQL Injection Payload Pattern", 45, re.compile(r"(\bunion\b.+\bselect\b|'\s*or\s*'1'\s*=\s*'1|\bdrop\s+table\b|\bsleep\s*\(\d+\))", re.IGNORECASE)),
    ("XSS-002", "Cross-Site Scripting Injection Vector", 38, re.compile(r"(<\s*script\b|onerror\s*=|onload\s*=|javascript\s*:)", re.IGNORECASE)),
    ("CMDI-003", "OS Command Injection Attempt", 50, re.compile(r"(;\s*(cat|id|whoami|sh|bash|curl|wget)\b|\$\([^)]+\)|\|\s*(sh|bash)\b|nc\s+-e)", re.IGNORECASE)),
    ("TRAV-004", "Directory / Path Traversal Sequence", 36, re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|/etc/shadow)", re.IGNORECASE)),
    ("JNDI-005", "Log4Shell / JNDI Lookup Exploit String", 55, re.compile(r"\$\{\s*jndi\s*:", re.IGNORECASE)),
    ("SSRF-006", "Cloud Metadata SSRF Target Probe", 48, re.compile(r"(169\.254\.169\.254|metadata\.google\.internal)", re.IGNORECASE)),
]

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")


def compute_attestation_digest(material: str, iterations: int = 18000) -> str:
    """Compute a PBKDF2-HMAC-SHA256 attestation digest for tamper-evident audit logs."""
    bounded_iters = max(1000, min(iterations, 150000))
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        material.encode("utf-8"),
        b"warden-secops-integrity-salt-v1",
        bounded_iters,
    )
    return derived.hex()


def classify_indicator(raw_indicator: str) -> str:
    value = raw_indicator.strip()
    if SHA256_RE.match(value):
        return "SHA256"
    if MD5_RE.match(value):
        return "MD5"
    if IPV4_RE.match(value):
        octets = [int(p) for p in value.split(".")]
        if all(0 <= o <= 255 for o in octets):
            return "IPV4"
    if DOMAIN_RE.match(value):
        return "DOMAIN"
    return "PAYLOAD"


def inspect_indicator(raw_indicator: str, deep_scan: bool = False) -> dict:
    indicator = raw_indicator.strip()
    indicator_type = classify_indicator(indicator)
    matched_rules: list[dict] = []
    risk_score = 5

    lowered = indicator.lower()

    if indicator_type == "IPV4" and indicator in KNOWN_MALICIOUS_IPS:
        matched_rules.append(
            {
                "rule_id": "TI-IP-101",
                "label": KNOWN_MALICIOUS_IPS[indicator],
                "weight": 82,
            }
        )
        risk_score += 82

    if indicator_type in {"SHA256", "MD5"} and lowered in KNOWN_MALICIOUS_HASHES:
        matched_rules.append(
            {
                "rule_id": "TI-HASH-201",
                "label": KNOWN_MALICIOUS_HASHES[lowered],
                "weight": 90,
            }
        )
        risk_score += 90

    if indicator_type == "DOMAIN" and any(bad in lowered for bad in KNOWN_MALICIOUS_DOMAINS):
        matched_rules.append(
            {
                "rule_id": "TI-DOM-301",
                "label": "Matched Threat-Intel C2 / Phishing Domain Feed",
                "weight": 78,
            }
        )
        risk_score += 78

    for rule_id, label, weight, pattern in PAYLOAD_SIGNATURES:
        if pattern.search(indicator):
            matched_rules.append({"rule_id": rule_id, "label": label, "weight": weight})
            risk_score += weight

    risk_score = min(100, risk_score)

    if risk_score >= 70:
        verdict = "CRITICAL"
        recommended_action = "Block source immediately, preserve forensic digest, and open a TRIAGE incident."
    elif risk_score >= 35:
        verdict = "ELEVATED"
        recommended_action = "Correlate against ingress WAF logs and place indicator under active watchlist."
    else:
        verdict = "CLEAR"
        recommended_action = "No known malicious IOC or OWASP attack vector matched."

    iterations = 55000 if deep_scan else 12000
    digest = compute_attestation_digest(f"ioc:{indicator_type}:{indicator}:{verdict}", iterations=iterations)

    return {
        "indicator": indicator,
        "indicator_type": indicator_type,
        "verdict": verdict,
        "risk_score": risk_score,
        "matched_rules": matched_rules,
        "findings_count": len(matched_rules),
        "recommended_action": recommended_action,
        "evidence_digest": digest,
    }


def evaluate_asset_audit(
    target_host: str,
    software_stack: str,
    exposure: str,
    vulnerabilities: list[dict],
    deep_scan: bool = False,
) -> dict:
    components = [c.strip().lower() for c in software_stack.split(",") if c.strip()]
    matched_cves = []
    for vuln in vulnerabilities:
        if vuln.get("status") == "PATCHED":
            continue
        comp = str(vuln.get("affected_component", "")).lower()
        if any(comp in c or c in comp for c in components):
            matched_cves.append(vuln)

    severity_weights = {"CRITICAL": 34, "HIGH": 22, "MEDIUM": 12, "LOW": 5}
    raw_score = sum(severity_weights.get(v.get("severity", "LOW"), 5) for v in matched_cves)
    multiplier = 1.25 if exposure.upper() == "EXTERNAL" else 1.0
    risk_score = min(100, int(round(raw_score * multiplier)))

    if risk_score >= 75:
        verdict = "CRITICAL"
    elif risk_score >= 45:
        verdict = "HIGH"
    elif risk_score >= 20:
        verdict = "MEDIUM"
    else:
        verdict = "LOW"

    iterations = 65000 if deep_scan else 20000
    digest = compute_attestation_digest(
        f"audit:{target_host}:{','.join(sorted(components))}:{len(matched_cves)}",
        iterations=iterations,
    )

    return {
        "target_host": target_host,
        "exposure": exposure.upper(),
        "components": components,
        "matched_cves": matched_cves,
        "findings_count": len(matched_cves),
        "risk_score": risk_score,
        "verdict": verdict,
        "evidence_digest": digest,
    }
