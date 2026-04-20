"""Fuzzy matching engine.

Tiers:
  HIGH   — exact domain match OR exact normalized company/synonym match
  MEDIUM — partial substring match (customer name contains or is contained in victim name)
  LOW    — keyword hit in description (only used when keyword_matching: true)
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Dict, List, Optional

# Suffixes to strip when normalizing company names.
_COMPANY_SUFFIXES = {
    "inc", "incorporated", "corp", "corporation", "co", "company",
    "llc", "llp", "lp", "ltd", "limited", "plc", "gmbh", "ag",
    "sarl", "sa", "bv", "nv", "pte", "pvt", "oy", "ab", "as",
    "srl", "spa", "kk", "sl",
}

_PUNCT_RE = re.compile(r"[^\w\s.]")
_WHITESPACE_RE = re.compile(r"\s+")

# Rough sanity limit for partial matches — avoids matching the substring "acme"
# against victim "Acme Global Megacorp International Solutions Worldwide".
_MIN_SUBSTRING_LEN = 4
_PARTIAL_RATIO_THRESHOLD = 0.72


HIGH = "high"
MEDIUM = "medium"
LOW = "low"


@dataclass
class Match:
    customer_domain: str
    customer_company: str
    victim: Dict
    confidence: str
    match_type: str
    matched_on: str

    def to_dict(self) -> Dict:
        return {
            "customer_domain": self.customer_domain,
            "customer_company": self.customer_company,
            "confidence": self.confidence,
            "match_type": self.match_type,
            "matched_on": self.matched_on,
        }


def normalize_company(name: str) -> str:
    """Normalize a company/victim string for comparison.

    - Lowercase
    - Strip punctuation (keep dots so domains survive)
    - Strip trailing legal suffixes (LLC, Inc, Corp, ...)
    - Collapse whitespace
    """
    if not name:
        return ""
    s = name.lower()
    s = _PUNCT_RE.sub(" ", s)
    s = _WHITESPACE_RE.sub(" ", s).strip()
    tokens = s.split()
    # Strip trailing legal suffix tokens.
    while tokens and tokens[-1].strip(".") in _COMPANY_SUFFIXES:
        tokens.pop()
    return " ".join(tokens)


def normalize_domain(domain: str) -> str:
    """Reduce a domain to host.tld (lower, no scheme, no www, no path)."""
    if not domain:
        return ""
    s = domain.lower().strip()
    s = re.sub(r"^https?://", "", s)
    s = s.split("/", 1)[0]
    if s.startswith("www."):
        s = s[4:]
    return s


def _similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def _extract_domains(text: str) -> List[str]:
    """Very permissive domain extractor used to find references in descriptions."""
    if not text:
        return []
    hits = re.findall(r"\b([a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+)\b", text.lower())
    return [normalize_domain(h) for h in hits]


def match_victim(customer: Dict, victim: Dict, keyword_matching: bool = False) -> Optional[Match]:
    """Return the best Match for a single customer/victim pair, or None.

    ``customer`` is a watchlist entry (dict). ``victim`` is a normalized
    feed record from :func:`feed.normalize_victim`.
    """
    cust_domain = normalize_domain(customer.get("domain", ""))
    cust_company = normalize_company(customer.get("company", ""))
    synonyms = [normalize_company(s) for s in (customer.get("synonyms") or []) if s]

    victim_name = normalize_company(victim.get("victim_name", ""))
    victim_domain = normalize_domain(victim.get("victim_domain", ""))
    victim_desc = (victim.get("description") or "").lower()

    # ---- HIGH: exact domain --------------------------------------------
    if cust_domain:
        if victim_domain and cust_domain == victim_domain:
            return Match(
                customer_domain=customer.get("domain", ""),
                customer_company=customer.get("company", ""),
                victim=victim,
                confidence=HIGH,
                match_type="domain_exact",
                matched_on=cust_domain,
            )
        # domain referenced in description
        if cust_domain in victim_desc or cust_domain in (victim.get("victim_name") or "").lower():
            return Match(
                customer_domain=customer.get("domain", ""),
                customer_company=customer.get("company", ""),
                victim=victim,
                confidence=HIGH,
                match_type="domain_in_post",
                matched_on=cust_domain,
            )
        # domain appears in any extracted domain from description
        for d in _extract_domains(victim_desc):
            if d == cust_domain:
                return Match(
                    customer_domain=customer.get("domain", ""),
                    customer_company=customer.get("company", ""),
                    victim=victim,
                    confidence=HIGH,
                    match_type="domain_in_post",
                    matched_on=cust_domain,
                )

    # ---- HIGH: exact company / synonym ---------------------------------
    candidates = [cust_company] + synonyms
    for cand in candidates:
        if not cand:
            continue
        if victim_name and cand == victim_name:
            return Match(
                customer_domain=customer.get("domain", ""),
                customer_company=customer.get("company", ""),
                victim=victim,
                confidence=HIGH,
                match_type="company_exact" if cand == cust_company else "synonym_exact",
                matched_on=cand,
            )

    # ---- MEDIUM: partial / high-ratio ----------------------------------
    best_partial: Optional[Match] = None
    best_ratio = 0.0
    for cand in candidates:
        if not cand or len(cand) < _MIN_SUBSTRING_LEN or not victim_name:
            continue
        if cand in victim_name or victim_name in cand:
            return Match(
                customer_domain=customer.get("domain", ""),
                customer_company=customer.get("company", ""),
                victim=victim,
                confidence=MEDIUM,
                match_type="company_partial",
                matched_on=cand,
            )
        ratio = _similarity(cand, victim_name)
        if ratio >= _PARTIAL_RATIO_THRESHOLD and ratio > best_ratio:
            best_ratio = ratio
            best_partial = Match(
                customer_domain=customer.get("domain", ""),
                customer_company=customer.get("company", ""),
                victim=victim,
                confidence=MEDIUM,
                match_type="company_fuzzy",
                matched_on=f"{cand}~{victim_name} ({ratio:.2f})",
            )
    if best_partial:
        return best_partial

    # ---- LOW: keyword in description -----------------------------------
    if keyword_matching:
        for cand in candidates:
            if cand and len(cand) >= _MIN_SUBSTRING_LEN and cand in victim_desc:
                return Match(
                    customer_domain=customer.get("domain", ""),
                    customer_company=customer.get("company", ""),
                    victim=victim,
                    confidence=LOW,
                    match_type="keyword_in_description",
                    matched_on=cand,
                )
        if cust_domain and cust_domain in victim_desc:
            return Match(
                customer_domain=customer.get("domain", ""),
                customer_company=customer.get("company", ""),
                victim=victim,
                confidence=LOW,
                match_type="keyword_in_description",
                matched_on=cust_domain,
            )

    return None


def match_watchlist(customers: List[Dict], victims: List[Dict], keyword_matching: bool = False) -> List[Match]:
    """Run all watchlist customers against all victims; return all matches."""
    matches: List[Match] = []
    for victim in victims:
        for customer in customers:
            m = match_victim(customer, victim, keyword_matching=keyword_matching)
            if m is not None:
                matches.append(m)
    return matches
