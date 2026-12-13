"""Rule-based BEC (Business Email Compromise) checker for .eml files.

Each warning sign adds points. The points are summed into a risk score
(capped at 100) and the score is mapped to a decision:

    0-29    ALLOW       deliver normally
    30-59   REVIEW      deliver with a warning, a person should check it
    60-100  QUARANTINE  hold the message

Checks:
  1. SPF / DKIM / DMARC results from the Authentication-Results header
     added by our own mail server (mx.company.kz).
  2. Look-alike domains (company-kz.com, cornpany.kz, supp1ier.example).
  3. Reply-To pointing to a different domain than From.
  4. Display name that claims authority (CEO, директор, басшы, or a known
     executive's name) while the address is outside the company.
  5. Keywords in Russian, Kazakh and English: urgency, payment, bank details
     change, gift cards, secrecy, payroll.

Usage:
    python bec_check.py dataset/ru_bec_01_ceo_fraud.eml
"""

from __future__ import annotations

import html
import re
import sys
from email import policy
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

# ---------------------------------------------------------------------------
# Settings of the protected organisation (all names and domains are fictional)
# ---------------------------------------------------------------------------
ORG_DOMAINS = {"company.kz"}
PARTNER_DOMAINS = {"supplier.example"}
TRUSTED_DOMAINS = ORG_DOMAINS | PARTNER_DOMAINS
FREE_MAIL_DOMAINS = {
    "gmail.com", "mail.ru", "yandex.ru", "yahoo.com",
    "outlook.com", "hotmail.com", "proton.me",
}
# Only Authentication-Results written by our own server are trusted:
# an attacker can put a fake "dmarc=pass" header into the message.
AUTHSERV_ID = "mx.company.kz"
# Executives whose names attackers like to put into the display name.
VIP_NAMES = [
    "nurlan asanov", "нурлан асанов", "нұрлан асанов",
    "dinara akhmetova", "динара ахметова",
]

REVIEW_FROM = 30
QUARANTINE_FROM = 60

# ---------------------------------------------------------------------------
# Rules and points
# ---------------------------------------------------------------------------
AUTH_RULES = {  # (method, result) -> points
    ("dmarc", "fail"): 25,
    ("spf", "fail"): 15,
    ("spf", "softfail"): 10,
    ("dkim", "fail"): 10,
}
LOOKALIKE_POINTS = 35
REPLY_TO_POINTS = 15
REPLY_TO_FREE_MAIL_POINTS = 10
AUTHORITY_POINTS = 20
ADDRESS_IN_NAME_POINTS = 15

AUTHORITY_WORDS = re.compile("|".join([
    r"\bceo\b", r"\bcfo\b", r"\bcoo\b", r"\bdirector\b", r"\bpresident\b",
    r"\bchairman\b", r"\bfounder\b", r"\bhead of\b", r"\bgeneral manager\b",
    r"\bдиректор\w*", r"\bгенеральн\w*", r"\bруководител\w*",
    r"\bпредседател\w*", r"\bглавн\w* бухгалтер\w*",
    r"\bбасшы\w*", r"\bтөраға\w*", r"\bбас есепші\w*",
]))

# (points, reason, patterns). The text is lower-cased, "ё" becomes "е" and
# whitespace is collapsed before matching. "\w*" lets a stem match any word
# ending, which matters for Russian and Kazakh grammar.
_CONTENT_RULES = [
    (10, "Urgency / time pressure", [
        r"\burgent\w*", r"\bimmediately\b", r"\basap\b", r"\bright away\b",
        r"\bas soon as possible\b", r"\btoday\b", r"\bend of (the )?day\b",
        r"\bwithin \d+ hours?\b",
        r"\bсрочн\w*", r"\bнемедленн\w*", r"\bбезотлагательн\w*",
        r"\bкак можно скорее\b", r"\bсегодня\b", r"\bдо конца (рабочего )?дня\b",
        r"\bшұғыл\w*", r"\bжедел\w*", r"\bдереу\b", r"\bтез арада\b",
        r"\bбүгін\w*", r"\bкүн соңына дейін\b",
    ]),
    (15, "Request to pay or transfer money", [
        r"\bpay\b", r"\bpayments?\b", r"\bwire\w*", r"\btransfer\w*",
        r"\binvoices?\b", r"\bremit\w*",
        r"\bоплат\w*", r"\bперевод\w*", r"\bпереве\w*", r"\bперечисл\w*",
        r"\bплатеж\w*", r"\bсчет на оплату\b", r"\bсчет-фактур\w*",
        r"\bтөле\w*", r"\bаудар\w*", r"\bшот-фактура\w*",
    ]),
    (25, "Bank details / account change", [
        r"\b(new|updated|changed|different) (bank|banking|account|card|iban)\b",
        r"\b(bank|banking|account|payment) (details|information|instructions)\b.{0,40}\b(changed|updated|new)\b",
        r"\bchange (of|in) (our )?bank\w*",
        r"\bнов\w* (банковск\w* )?(реквизит\w*|счет\w*|карт\w*)",
        r"\bреквизит\w*.{0,40}\b(изменил\w*|изменен\w*|сменил\w*|поменял\w*|обновил\w*|обновлен\w*)",
        r"\b(изменил\w*|изменен\w*|сменил\w*|смен\w*|поменял\w*|обновил\w*|обновлен\w*).{0,30}\bреквизит\w*",
        r"\bжаңа (банк )?(деректеме\w*|шот\w*|карта\w*)",
        r"\bдеректеме\w*.{0,40}\bөзгер\w*",
        r"\bөзгер\w*.{0,30}\b(деректеме\w*|шот\w*)",
    ]),
    (25, "Gift card / voucher request", [
        r"\bgift ?cards?\b", r"\bvouchers?\b",
        r"\b(itunes|google play|steam|amazon|apple) (gift )?cards?\b",
        r"\b(redemption|claim) codes?\b",
        r"\bподарочн\w* (карт\w*|сертификат\w*)",
        r"\bсыйлық (карта\w*|сертификат\w*)",
    ]),
    (15, "Secrecy / bypassing normal checks", [
        r"\bconfidential\w*", r"\bdiscreet\w*",
        r"\bkeep (this|it) (between us|private|quiet|to yourself)\b",
        r"\bdo(n't| not) (tell|discuss|mention|call|contact)\b",
        r"\bконфиденциальн\w*", r"\bмежду нами\b", r"\bникому не\b",
        r"\bне (звоните|говорите|сообщайте|обсуждайте)\b",
        r"\bқұпия\w*", r"\bешкімге (айтпа\w*|хабарлама\w*|көрсетпе\w*)",
        r"\bқоңырау шалма\w*",
    ]),
    (15, "Salary / payroll details", [
        r"\bpayroll\b", r"\bsalary\b", r"\bdirect deposit\b", r"\bpaycheck\w*",
        r"\bзарплат\w*", r"\bзаработн\w* плат\w*",
        r"\bжалақ\w*",
    ]),
]
CONTENT_RULES = [(points, reason, re.compile("|".join(patterns)))
                 for points, reason, patterns in _CONTENT_RULES]

# Characters that look like other characters in a domain name.
_HOMOGLYPHS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "5": "s",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
})


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _raw_headers(msg: Message, name: str) -> list[str]:
    """Raw (still RFC 2047 encoded) header values, unfolded to one line."""
    values = []
    for key, value in msg.raw_items():
        if key.lower() == name.lower():
            try:  # raw 8-bit UTF-8 headers arrive as surrogate escapes
                value = value.encode("ascii", "surrogateescape").decode("utf-8", "replace")
            except UnicodeError:
                pass
            values.append(" ".join(value.split()))
    return values


def _raw_header(msg: Message, name: str) -> str:
    values = _raw_headers(msg, name)
    return values[0] if values else ""


def _decode(value: str) -> str:
    """Decode RFC 2047 encoded-words (=?utf-8?b?...?=) into readable text.

    The standard decoder joins adjacent encoded-words without adding a space,
    unlike the address parser of policy.default, which can split a Cyrillic
    word in two ("генеральн ый").
    """
    try:
        return " ".join(str(make_header(decode_header(value))).split())
    except Exception:  # broken encoded-word: keep the text as it is
        return value


def _header(msg: Message, name: str) -> str:
    return _decode(_raw_header(msg, name))


def _domain(address: str) -> str:
    if "@" not in address:
        return ""
    domain = address.rsplit("@", 1)[1].strip().strip(".").lower()
    try:  # xn--... (punycode) -> unicode, so Cyrillic look-alikes become visible
        domain = domain.encode("ascii").decode("idna")
    except UnicodeError:
        pass
    return domain


def _belongs_to(domain: str, domains: set[str]) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in domains)


def _skeleton(domain: str) -> str:
    return domain.lower().translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def _levenshtein(a: str, b: str) -> int:
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def _normalize(text: str) -> str:
    text = text.lower().replace("ё", "е").replace("’", "'")
    return " ".join(text.split())


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------
def find_lookalike(domain: str) -> str | None:
    """Return the trusted domain that `domain` imitates, or None."""
    if not domain or _belongs_to(domain, TRUSTED_DOMAINS):
        return None
    for trusted in sorted(TRUSTED_DOMAINS):
        brand = trusted.split(".")[0]
        if (_skeleton(domain) == _skeleton(trusted)               # cornpany.kz, supp1ier.example
                or _levenshtein(domain, trusted) <= 2              # compnay.kz
                or (len(brand) >= 5 and brand in _skeleton(domain))):  # company-kz.com
            return trusted
    return None


def auth_results(msg: Message) -> dict:
    """SPF/DKIM/DMARC results from the header written by our own server."""
    found: dict[str, str] = {}
    for value in _raw_headers(msg, "Authentication-Results"):
        if value.strip().lower().startswith(AUTHSERV_ID):
            for method, result in re.findall(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", value.lower()):
                found.setdefault(method, result)
            break
    return {method: found.get(method, "none") for method in ("spf", "dkim", "dmarc")}


def authority_claim(display_name: str) -> str | None:
    """Return the title or VIP name used in the display name, or None."""
    name = " ".join(display_name.lower().split())
    match = AUTHORITY_WORDS.search(name)
    if match:
        return match.group(0)
    words = set(re.findall(r"\w+", name))
    for vip in VIP_NAMES:
        if set(vip.split()) <= words:
            return vip
    return None


def _decode_part(part: Message) -> str:
    """Decode a text part. Many emails (and pasted text) declare no charset,
    which Python treats as ASCII, so UTF-8 and Windows-1251 are tried next."""
    payload = part.get_payload(decode=True) or b""
    for encoding in (part.get_content_charset(), "utf-8", "cp1251"):
        if not encoding:
            continue
        try:
            return payload.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return payload.decode("utf-8", errors="replace")


def html_to_text(source: str) -> str:
    """Very small HTML -> text conversion, used only for keyword matching."""
    text = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", source)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</h\d>|</li>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    return html.unescape(text)


def extract_body(msg: Message) -> tuple[str, str]:
    """Return (plain text used for analysis, raw HTML source if any)."""
    plain, html_parts = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        content_type = part.get_content_type()
        if content_type == "text/plain":
            plain.append(_decode_part(part))
        elif content_type == "text/html":
            html_parts.append(_decode_part(part))
    html_source = "\n".join(html_parts)
    text = "\n".join(plain) if plain else html_to_text(html_source)
    return text.strip(), html_source


def decide(score: int) -> str:
    if score >= QUARANTINE_FROM:
        return "QUARANTINE"
    if score >= REVIEW_FROM:
        return "REVIEW"
    return "ALLOW"


# ---------------------------------------------------------------------------
# Main entry points
# ---------------------------------------------------------------------------
def check_email(raw: bytes | str) -> dict:
    """Analyse one email (raw RFC 822 bytes or text) and return the verdict."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    # Split name and address first, then decode only the name: a decoded name
    # may contain commas or quotes that would confuse the address parser.
    raw_from = _raw_header(msg, "From")
    encoded_name, address = parseaddr(raw_from)
    display_name = _decode(encoded_name)
    sender = f"{display_name} <{address}>" if display_name else (address or _decode(raw_from))
    from_domain = _domain(address)
    raw_reply_to = _raw_header(msg, "Reply-To")
    reply_to = _decode(raw_reply_to)
    reply_domain = _domain(parseaddr(raw_reply_to)[1])
    subject = _header(msg, "Subject")
    body, html_source = extract_body(msg)
    auth = auth_results(msg)

    reasons: list[dict] = []

    def add(points: int, reason: str) -> None:
        reasons.append({"points": points, "reason": reason})

    # 1. Sender authentication
    for (method, result), points in AUTH_RULES.items():
        if auth[method] == result:
            add(points, f"{method.upper()} = {result}: the sender address may be forged")

    # 2. Look-alike domains
    for label, domain in (("From", from_domain), ("Reply-To", reply_domain)):
        if label == "Reply-To" and domain == from_domain:
            continue
        imitated = find_lookalike(domain)
        if imitated:
            add(LOOKALIKE_POINTS, f"{label} domain '{domain}' imitates trusted domain '{imitated}'")

    # 3. Reply-To mismatch
    if reply_domain and from_domain and reply_domain != from_domain:
        add(REPLY_TO_POINTS, f"Replies go to another domain: '{reply_domain}' instead of '{from_domain}'")
        if reply_domain in FREE_MAIL_DOMAINS and from_domain not in FREE_MAIL_DOMAINS:
            add(REPLY_TO_FREE_MAIL_POINTS, f"Replies go to a free mailbox ({reply_domain})")

    # 4. Display name authority / spoofing
    claim = authority_claim(display_name)
    if claim and not _belongs_to(from_domain, ORG_DOMAINS):
        add(AUTHORITY_POINTS, f"Display name claims authority ('{claim}') but the address "
                              f"is outside the company ({from_domain or 'unknown'})")
    shown = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", display_name)
    if shown and shown.group(0).lower() != address.lower():
        add(ADDRESS_IN_NAME_POINTS, f"Display name shows a different address ({shown.group(0)})")

    # 5. Content keywords (ru / kk / en)
    text = _normalize(subject + "\n" + body)
    for points, reason, pattern in CONTENT_RULES:
        match = pattern.search(text)
        if match:
            add(points, f'{reason}: "{match.group(0)[:60]}"')

    score = min(100, sum(r["points"] for r in reasons))
    return {
        "sender": sender,
        "reply_to": reply_to,
        "subject": subject,
        "from_domain": from_domain,
        "auth": auth,
        "body": body,
        "html_source": html_source,
        "score": score,
        "decision": decide(score),
        "reasons": reasons,
    }


def check_file(path: str | Path) -> dict:
    return check_email(Path(path).read_bytes())


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("Usage: python bec_check.py <file.eml>")
        return 2
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    result = check_file(argv[1])
    print(f"From:     {result['sender']}")
    print(f"Subject:  {result['subject']}")
    print(f"Auth:     SPF={result['auth']['spf']} DKIM={result['auth']['dkim']} "
          f"DMARC={result['auth']['dmarc']}")
    print(f"Score:    {result['score']}/100 -> {result['decision']}")
    for reason in result["reasons"]:
        print(f"  +{reason['points']:>2}  {reason['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
