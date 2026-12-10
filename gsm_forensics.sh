#!/usr/bin/env bash
# ==============================================================================
# gsm_forensics.sh - Modular 2G/GSM Packet Capture Forensics & Security Auditor
# ==============================================================================
# Parses GSM .pcap / .pcapng captures (GSMTAP, Abis, Um) in a single optimized
# tshark pass and streams extracted signaling fields into an embedded Python 3
# forensics engine for:
#   1. Subscriber & Hardware Identification (IMSI / IMEI / TMSI + TAC lookup
#      + TMSI<->IMSI correlation across Location Updating / TMSI Reallocation)
#   2. 3GPP TS 24.008 BCD Call Metadata Decoding (nibble-swapping + 0xF padding)
#   3. SMS PDU Extraction & 3GPP TS 23.038 7-Bit Septet / UCS-2 Decoding
#   4. Ciphering & Encryption Audit (A5/0, A5/1, A5/2, A5/3+)
#   5. Authentication Vector (RAND/SRES) Pairing & Replay Detection
#   6. Cell Tower Fingerprinting & Heuristic IMSI-Catcher / Rogue BTS Detection
#
# Dependencies: tshark (Wireshark CLI), python3 (>= 3.8)
# ==============================================================================

set -euo pipefail

# ----------------------------- Defaults & Globals -----------------------------
SCRIPT_NAME="$(basename "$0")"
PCAP_FILE=""
OUTPUT_FORMAT="table"
ALERTS_ONLY="false"
TMP_PY=""
TMP_ERR=""

# ------------------------------- Cleanup Trap ---------------------------------
cleanup() {
    [[ -n "${TMP_PY:-}" && -f "$TMP_PY" ]] && rm -f "$TMP_PY"
    [[ -n "${TMP_ERR:-}" && -f "$TMP_ERR" ]] && rm -f "$TMP_ERR"
}
trap cleanup EXIT INT TERM

# ---------------------------------- Helpers -----------------------------------
die() {
    printf '[ERROR] %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<EOF
Usage: ${SCRIPT_NAME} -f <capture.pcap|pcapng> [-o <table|json|csv>] [--alerts-only]

Options:
  -f, --file <path>         Input GSM packet capture (.pcap / .pcapng) [required]
  -o, --output <format>     Output format: table (default), json, or csv
      --alerts-only         Display only security anomalies and weak ciphering findings
  -h, --help                Show this help message and exit

Examples:
  ${SCRIPT_NAME} -f capture.pcap
  ${SCRIPT_NAME} -f gsmtap_trace.pcapng -o json > report.json
  ${SCRIPT_NAME} -f abis_dump.pcap -o csv > findings.csv
  ${SCRIPT_NAME} -f field_capture.pcap --alerts-only
EOF
}

# ------------------------------ Argument Parsing ------------------------------
if [[ $# -eq 0 ]]; then
    usage >&2
    exit 1
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--file)
            [[ $# -lt 2 ]] && die "Option '$1' requires a file path argument."
            PCAP_FILE="$2"
            shift 2
            ;;
        -o|--output)
            [[ $# -lt 2 ]] && die "Option '$1' requires an output format (table|json|csv)."
            OUTPUT_FORMAT="$2"
            shift 2
            ;;
        --alerts-only)
            ALERTS_ONLY="true"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown argument: '$1'. Run '${SCRIPT_NAME} --help' for usage."
            ;;
    esac
done

# ----------------------------- Input Validation -------------------------------
[[ -z "$PCAP_FILE" ]] && die "Input capture file is required (-f <file.pcap>)."
[[ -e "$PCAP_FILE" ]] || die "Capture file not found: '${PCAP_FILE}'"
[[ -f "$PCAP_FILE" ]] || die "Path is not a regular file: '${PCAP_FILE}'"
[[ -r "$PCAP_FILE" ]] || die "Capture file is not readable: '${PCAP_FILE}'"
[[ -s "$PCAP_FILE" ]] || die "Capture file is empty: '${PCAP_FILE}'"

case "$OUTPUT_FORMAT" in
    table|json|csv) ;;
    *) die "Invalid output format '${OUTPUT_FORMAT}'. Expected: table, json, or csv." ;;
esac

# --------------------------- Dependency Validation ----------------------------
if ! command -v tshark >/dev/null 2>&1; then
    die "Required dependency 'tshark' not found in PATH. Install Wireshark/tshark (e.g., 'apt install tshark' or 'brew install wireshark')."
fi

if ! command -v python3 >/dev/null 2>&1; then
    die "Required dependency 'python3' not found in PATH. Install Python 3.8+."
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
    die "Python 3.8 or higher is required. Detected: $(python3 --version 2>&1)"
fi

# --------------------- Materialize Embedded Python Engine ---------------------
TMP_PY="$(mktemp "${TMPDIR:-/tmp}/gsm_forensics_engine.XXXXXX.py")"
TMP_ERR="$(mktemp "${TMPDIR:-/tmp}/gsm_forensics_tshark.XXXXXX.err")"

cat <<'PYEOF' > "$TMP_PY"
#!/usr/bin/env python3
"""
Modular GSM / 2G Signaling Forensics Processor.
Consumes a single-pass TSV stream from `tshark -T fields -E header=y` on stdin
and outputs structured terminal tables, JSON, or CSV reports.
"""

from __future__ import annotations

import csv
import datetime
import io
import json
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


# ==============================================================================
# Constants & Reference Tables
# ==============================================================================

# 3GPP TS 24.008 Mobility Management (MM) Message Types
MM_MSG_TYPES: Dict[int, str] = {
    0x01: "IMSI Detach Indication",
    0x02: "Location Updating Accept",
    0x04: "Location Updating Reject",
    0x08: "Location Updating Request",
    0x11: "Authentication Reject",
    0x12: "Authentication Request",
    0x14: "Authentication Response",
    0x18: "Identity Request",
    0x19: "Identity Response",
    0x1A: "TMSI Reallocation Command",
    0x1B: "TMSI Reallocation Complete",
    0x21: "CM Service Accept",
    0x22: "CM Service Reject",
    0x23: "CM Service Abort",
    0x24: "CM Service Request",
    0x28: "CM Re-establishment Request",
}

# 3GPP TS 44.018 Radio Resource (RR) Message Types
RR_MSG_TYPES: Dict[int, str] = {
    0x21: "Paging Request Type 1",
    0x22: "Paging Request Type 2",
    0x24: "Paging Request Type 3",
    0x27: "Paging Response",
    0x32: "Ciphering Mode Complete",
    0x35: "Ciphering Mode Command",
    0x3F: "Immediate Assignment",
}

# 3GPP TS 24.008 Mobile Identity Types
IDENTITY_TYPES: Dict[int, str] = {
    1: "IMSI",
    2: "IMEI",
    3: "IMEISV",
    4: "TMSI/P-TMSI",
    5: "TMGI",
}

# 3GPP TS 44.018 Ciphering Algorithm Identifier (when SC == 1)
A5_ALGORITHMS: Dict[int, str] = {
    0: "A5/1",
    1: "A5/2",
    2: "A5/3",
    3: "A5/4",
    4: "A5/5",
    5: "A5/6",
    6: "A5/7",
}

# Built-in 8-digit IMEI TAC (Type Allocation Code) vendor dictionary
TAC_DATABASE: Dict[str, str] = {
    # Apple
    "01300600": "Apple (iPhone 4S)",
    "01332700": "Apple (iPhone 5)",
    "35200206": "Apple (iPhone 5s)",
    "35440606": "Apple (iPhone 6)",
    "35541507": "Apple (iPhone 6s)",
    "35916007": "Apple (iPhone 7)",
    "35674108": "Apple (iPhone 8)",
    "35485309": "Apple (iPhone X)",
    "35304210": "Apple (iPhone 11)",
    "35301111": "Apple (iPhone 12)",
    "35141222": "Apple (iPhone 13)",
    "35455188": "Apple (iPhone 14)",
    "35664971": "Apple (iPhone 15)",
    # Samsung
    "35186905": "Samsung (Galaxy S3)",
    "35714105": "Samsung (Galaxy S4)",
    "35255806": "Samsung (Galaxy S5)",
    "35966806": "Samsung (Galaxy S6)",
    "35732807": "Samsung (Galaxy S7)",
    "35820908": "Samsung (Galaxy S8)",
    "35569509": "Samsung (Galaxy S9)",
    "35612510": "Samsung (Galaxy S10)",
    "35274511": "Samsung (Galaxy S20)",
    "35412842": "Samsung (Galaxy S21)",
    "35001688": "Samsung (Galaxy S22)",
    "35089261": "Samsung (Galaxy S23)",
    "35328490": "Samsung (Galaxy A Series)",
    # Google
    "35361607": "Google (Pixel)",
    "35803508": "Google (Pixel 2)",
    "35812309": "Google (Pixel 3)",
    "35293310": "Google (Pixel 4)",
    "35566011": "Google (Pixel 5)",
    "35454917": "Google (Pixel 6)",
    "35365249": "Google (Pixel 7)",
    "35613982": "Google (Pixel 8)",
    # Nokia / HMD
    "35197500": "Nokia (Classic GSM Handset)",
    "35321401": "Nokia (3310 / Feature Phone)",
    "35481204": "Nokia (Lumia Series)",
    "35790509": "HMD Global (Nokia Android)",
    # Motorola
    "35160200": "Motorola (C118/C123 GSM)",
    "35390705": "Motorola (Moto G Series)",
    "35547608": "Motorola (Moto E/G Series)",
    # Xiaomi / Redmi
    "86123404": "Xiaomi (Redmi Series)",
    "86561204": "Xiaomi (Mi Series)",
    "86789105": "Xiaomi (Redmi Note Series)",
    # Huawei
    "86245603": "Huawei (P Series)",
    "86762103": "Huawei (Mate Series)",
    "86843204": "Huawei (P30/P40 Series)",
    # OnePlus
    "86387603": "OnePlus (OnePlus 5/6)",
    "86891404": "OnePlus (OnePlus 7/8)",
    "86942105": "OnePlus (OnePlus 9/10)",
    # Sony
    "35213606": "Sony Mobile (Xperia Series)",
    "35652809": "Sony Mobile (Xperia XZ/1)",
    # Cellular Modems / IoT Modules (common in GSM testing & telemetry)
    "35151305": "Sierra Wireless (AirPrime Modem)",
    "35265610": "u-blox (SARA/LARA GSM Module)",
    "86071902": "SIMCom (SIM800/SIM900 GSM Module)",
    "86110703": "Quectel (M95/EC25 Cellular Module)",
    "86526304": "Quectel (BG96/EG25 Cellular Module)",
    "35751805": "Telit (GL865/LE910 Cellular Module)",
    "01326600": "Option / Sierra Wireless WWAN",
}

# Reporting Body Identifier (first 2 digits of TAC) fallback map
RBI_FALLBACK: Dict[str, str] = {
    "00": "Test / Experimental IMEI (RBI 00)",
    "01": "CTIA Allocated (North America, RBI 01)",
    "10": "DECT Forum (RBI 10)",
    "30": "Iridium (RBI 30)",
    "33": "DGPT / France (RBI 33)",
    "35": "BABT Allocated (Global/EU, RBI 35)",
    "44": "BABT Allocated (RBI 44)",
    "45": "BABT Allocated (RBI 45)",
    "49": "BZT / Germany (RBI 49)",
    "50": "BZT / ETS (RBI 50)",
    "51": "Cetecom ICT (RBI 51)",
    "52": "Cetecom (RBI 52)",
    "53": "TUV (RBI 53)",
    "54": "Phoenix Testlab (RBI 54)",
    "86": "TAF Allocated (China, RBI 86)",
    "91": "MSAI Allocated (India, RBI 91)",
    "98": "BABT Allocated (RBI 98)",
    "99": "GHA Allocated (Global, RBI 99)",
}

# 3GPP TS 23.038 GSM 7-Bit Default Alphabet (Basic Character Set)
GSM7_BASIC: Tuple[str, ...] = (
    "@", "£", "$", "¥", "è", "é", "ù", "ì", "ò", "Ç", "\n", "Ø", "ø", "\r", "Å", "å",
    "Δ", "_", "Φ", "Γ", "Λ", "Ω", "Π", "Ψ", "Σ", "Θ", "Ξ", "\x1b", "Æ", "æ", "ß", "É",
    " ", "!", "\"", "#", "¤", "%", "&", "'", "(", ")", "*", "+", ",", "-", ".", "/",
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", ":", ";", "<", "=", ">", "?",
    "¡", "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O",
    "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z", "Ä", "Ö", "Ñ", "Ü", "§",
    "¿", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o",
    "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z", "ä", "ö", "ñ", "ü", "à",
)

# 3GPP TS 23.038 GSM 7-Bit Extension Table (preceded by 0x1B ESC)
GSM7_EXT: Dict[int, str] = {
    0x0A: "\f",
    0x14: "^",
    0x28: "{",
    0x29: "}",
    0x2F: "\\",
    0x3C: "[",
    0x3D: "~",
    0x3E: "]",
    0x40: "|",
    0x65: "€",
}

# 3GPP TS 24.008 Table 10.5.118 BCD Digit Mapping
BCD_NIBBLE_MAP: Dict[int, str] = {
    0x0: "0", 0x1: "1", 0x2: "2", 0x3: "3",
    0x4: "4", 0x5: "5", 0x6: "6", 0x7: "7",
    0x8: "8", 0x9: "9", 0xA: "*", 0xB: "#",
    0xC: "a", 0xD: "b", 0xE: "c",
}

# Suspicious/Reserved LACs commonly seen in misconfigured or rogue BTS setups
SUSPICIOUS_LACS: Set[int] = {0x0000, 0x0001, 0xFFFE, 0xFFFF}


# ==============================================================================
# Module 1: Helpers & TAC Lookup
# ==============================================================================

def parse_int_auto(val: str) -> Optional[int]:
    """Parse decimal or 0x-prefixed hex string into an int safely."""
    if not val:
        return None
    s = val.strip()
    try:
        return int(s, 0)
    except ValueError:
        try:
            return int(s, 16)
        except ValueError:
            return None


def split_agg(raw: str) -> List[str]:
    """Split tshark pipe-aggregated multi-value field into clean tokens."""
    if not raw:
        return []
    return [item.strip() for item in raw.split("|") if item.strip()]


def normalize_hex(raw: str) -> str:
    """Strip separators (colons, spaces, 0x) and return lowercase hex."""
    cleaned = re.sub(r"0x", "", raw.strip(), flags=re.IGNORECASE)
    return re.sub(r"[^0-9a-fA-F]", "", cleaned).lower()


def normalize_tmsi(raw: str) -> str:
    """Normalize TMSI to canonical 0xXXXXXXXX format."""
    h = normalize_hex(raw)
    if not h:
        return raw.strip()
    return f"0x{h.zfill(8)}"


def format_timestamp(epoch_str: str) -> str:
    """Convert tshark frame.time_epoch to ISO-8601 UTC timestamp."""
    if not epoch_str:
        return ""
    try:
        dt = datetime.datetime.fromtimestamp(float(epoch_str), tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"
    except (ValueError, OSError, OverflowError):
        return epoch_str


def lookup_tac_vendor(imei_or_sv: str) -> str:
    """Identify device vendor from the 8-digit IMEI TAC prefix."""
    digits = re.sub(r"\D", "", imei_or_sv)
    if len(digits) < 8:
        return "Invalid/Short IMEI"
    tac = digits[:8]
    if tac in TAC_DATABASE:
        return TAC_DATABASE[tac]
    rbi = digits[:2]
    if rbi in RBI_FALLBACK:
        return f"Unknown TAC {tac} [{RBI_FALLBACK[rbi]}]"
    return f"Unknown TAC ({tac})"


# ==============================================================================
# Module 2: 3GPP TS 24.008 Nibble-Swapping BCD Call Metadata Decoder
# ==============================================================================

def decode_bcd_hex(raw_hex: str, has_ton_npi: Optional[bool] = None) -> str:
    """
    Decode a 3GPP TS 24.008 BCD number from raw hex bytes.

    Each digit octet packs two digits in swapped-nibble order:
      - low nibble  (octet & 0x0F) = first digit
      - high nibble (octet >> 4)   = second digit
      - 0xF nibble indicates end-of-number filler padding.

    When a TON/NPI header octet is present (e.g., 0x91 = International E.164,
    0x81 = Unknown E.164), handles optional octet 3a (when ext bit 7 == 0)
    and prepends '+' for international Type of Number (TON == 0b001).
    """
    hex_str = normalize_hex(raw_hex)
    if not hex_str:
        return ""
    if len(hex_str) % 2 != 0:
        hex_str += "f"

    try:
        octets = bytes.fromhex(hex_str)
    except ValueError:
        return raw_hex.strip()

    if not octets:
        return ""

    prefix = ""
    idx = 0

    # Auto-detect TS 24.008 TON/NPI header byte if not explicitly specified
    if has_ton_npi is None:
        first = octets[0]
        npi = first & 0x0F
        ton = (first >> 4) & 0x07
        ext = (first >> 7) & 0x01
        # Typical TON/NPI octets: ext=1 with standard NPI (0,1,3,4,8,9), or ext=0 with octet 3a having ext=1
        if len(octets) >= 2 and ext == 1 and npi in (0x0, 0x1, 0x3, 0x4, 0x8, 0x9) and ton <= 0x6:
            # High-confidence TON/NPI header (e.g., 0x81, 0x91, 0xA1, 0x80, 0x90)
            has_ton_npi = first in (0x80, 0x81, 0x90, 0x91, 0xA0, 0xA1, 0xB1, 0xC1, 0xD0)
        elif len(octets) >= 3 and ext == 0 and (octets[1] & 0x80) == 0x80 and npi in (0x0, 0x1):
            has_ton_npi = True
        else:
            has_ton_npi = False

    if has_ton_npi and len(octets) >= 2:
        header = octets[0]
        ext = (header >> 7) & 0x01
        ton = (header >> 4) & 0x07
        if ton == 0x01:
            prefix = "+"
        idx = 1
        # Skip octet 3a (Presentation/Screening Indicator) if extension bit == 0
        if ext == 0 and idx < len(octets):
            idx += 1

    digits: List[str] = []
    for byte in octets[idx:]:
        low = byte & 0x0F
        high = (byte >> 4) & 0x0F

        if low == 0x0F:
            break
        digits.append(BCD_NIBBLE_MAP.get(low, "?"))

        if high == 0x0F:
            break
        digits.append(BCD_NIBBLE_MAP.get(high, "?"))

    return prefix + "".join(digits)


def decode_party_number(raw_value: str) -> Tuple[str, str]:
    """
    Intelligently decode a tshark calling/called party number field.
    Returns (decoded_number, decoding_source) where decoding_source is
    'tshark' if already resolved to clean digits, or 'bcd-decoder' if
    nibble-swapped from raw hex octets.
    """
    val = raw_value.strip()
    if not val:
        return "", "none"

    # Already cleanly decoded by tshark (e.g., "+14155550199", "07700900123", "*#06#")
    if re.fullmatch(r"\+?[0-9*#]{3,20}", val):
        return val, "tshark"

    # Raw hex bytes (colon-separated, space-separated, 0x-prefixed, or contains hex A-F / 0xF padding)
    if re.fullmatch(r"(?:0x)?[0-9a-fA-F:\s-]+", val) and (
        ":" in val or " " in val or val.lower().startswith("0x") or re.search(r"[a-fA-F]", val)
    ):
        decoded = decode_bcd_hex(val)
        return (decoded or val), "bcd-decoder"

    return val, "raw"


# ==============================================================================
# Module 3: 3GPP TS 23.038 GSM 7-Bit Default Alphabet & Fallback SMS Decoder
# ==============================================================================

def unpack_gsm7_septets(raw_hex: str, udhl_present: bool = False, udl: Optional[int] = None) -> str:
    """
    Unpack a 3GPP TS 23.038 GSM 7-bit default alphabet packed hex payload.
    Supports User Data Header (UDH) alignment fill bits and 0x1B extension
    escape sequences.
    """
    hex_str = normalize_hex(raw_hex)
    if not hex_str or len(hex_str) % 2 != 0:
        return ""

    try:
        data = bytes.fromhex(hex_str)
    except ValueError:
        return ""

    if not data:
        return ""

    start_bit = 0
    udh_septets = 0
    if udhl_present:
        udhl = data[0]
        udh_total_bytes = 1 + udhl
        if udh_total_bytes >= len(data):
            return ""
        udh_bits = udh_total_bytes * 8
        fill_bits = (7 - (udh_bits % 7)) % 7
        start_bit = udh_bits + fill_bits
        udh_septets = start_bit // 7

    total_bits = len(data) * 8
    max_septets = max(0, (total_bits - start_bit) // 7)
    if udl is not None and udl >= 0:
        num_septets = min(max_septets, max(0, udl - udh_septets))
    else:
        num_septets = max_septets

    # Little-endian bit stream matches TS 23.038 septet packing order directly
    bit_stream = int.from_bytes(data, byteorder="little")
    septets: List[int] = [
        (bit_stream >> (start_bit + i * 7)) & 0x7F for i in range(num_septets)
    ]

    # Drop TS 23.038 trailing 7-bit zero padding ('@') when UDL wasn't supplied
    # and the final octet holds 7 zero fill bits (aligned 8-septet boundary).
    if udl is None and septets and septets[-1] == 0x00 and (len(data) * 8 - start_bit) % 7 == 0:
        if (data[-1] & 0xFE) == 0:
            septets.pop()

    chars: List[str] = []
    escaped = False
    for code in septets:
        if escaped:
            chars.append(GSM7_EXT.get(code, " "))
            escaped = False
        elif code == 0x1B:
            escaped = True
        else:
            chars.append(GSM7_BASIC[code])

    return "".join(chars)


def decode_sms_payload(
    tshark_text: str,
    raw_tp_ud: str,
    dcs_raw: str = "",
    udl_raw: str = "",
    udhi_raw: str = "",
) -> Tuple[str, str]:
    """
    Resolve SMS body text. Prefers tshark's decoded text if present and not raw
    hex; otherwise falls back to UCS-2 (UTF-16BE) or GSM 7-bit septet unpacking.
    Returns (decoded_text, decoder_used).
    """
    if tshark_text:
        return tshark_text, "tshark"

    if not raw_tp_ud:
        return "", "empty"

    dcs = parse_int_auto(dcs_raw)
    udl = parse_int_auto(udl_raw)
    udhi = parse_int_auto(udhi_raw) == 1

    # Check Data Coding Scheme (3GPP TS 23.038 Section 4):
    # General Data Coding (bits 7..6 == 00) -> bits 3..2: 00=GSM7, 01=8-bit, 10=UCS2
    if dcs is not None and (dcs & 0xC0) == 0x00:
        alphabet = (dcs >> 2) & 0x03
        if alphabet == 0x02:  # UCS-2 (UTF-16BE)
            hex_str = normalize_hex(raw_tp_ud)
            try:
                raw_bytes = bytes.fromhex(hex_str)
                if udhi and raw_bytes:
                    udhl = raw_bytes[0]
                    raw_bytes = raw_bytes[1 + udhl:]
                return raw_bytes.decode("utf-16-be", errors="replace"), "ucs2-fallback"
            except ValueError:
                pass
        elif alphabet == 0x01:  # 8-bit binary data
            return f"[8-bit binary: {normalize_hex(raw_tp_ud)}]", "8bit-raw"

    decoded = unpack_gsm7_septets(raw_tp_ud, udhl_present=udhi, udl=udl)
    if decoded:
        return decoded, "gsm7-fallback"
    return f"[Raw TP-UD: {raw_tp_ud}]", "raw"


# ==============================================================================
# Data Models
# ==============================================================================

@dataclass
class Alert:
    severity: str       # CRITICAL, HIGH, MEDIUM, LOW
    category: str       # CIPHERING, IMSI_CATCHER, AUTH_REPLAY, CELL_ANOMALY
    frame: str
    timestamp: str
    summary: str
    details: str


@dataclass
class TmsiMapping:
    tmsi: str
    imsi: str
    frame: str
    timestamp: str
    source_message: str
    confidence: str


@dataclass
class CallRecord:
    frame: str
    timestamp: str
    calling_number: str
    called_number: str
    msisdn: str
    decoder: str
    imsi_or_tmsi: str


@dataclass
class SmsRecord:
    frame: str
    timestamp: str
    sender: str
    recipient: str
    scts: str
    text: str
    decoder: str


@dataclass
class CipherEvent:
    frame: str
    timestamp: str
    sc: int
    algorithm: str
    status: str         # CRITICAL, WARNING, OK
    channel: str
    subscriber: str


@dataclass
class AuthVector:
    req_frame: str
    resp_frame: str
    timestamp: str
    rand: str
    sres: str
    subscriber: str
    replayed: bool = False


@dataclass
class CellTower:
    mcc: str
    mnc: str
    lac: str
    cell_id: str
    arfcn: str
    first_seen_frame: str
    last_seen_frame: str
    packet_count: int = 0


# ==============================================================================
# Core Forensics Engine
# ==============================================================================

class GSMForensicsEngine:
    """Single-pass streaming analyzer for GSM signaling TSV records."""

    def __init__(self, pcap_file: str) -> None:
        self.pcap_file = pcap_file
        self.total_frames = 0

        # Module 1: Subscribers & Hardware
        self.imsis: Dict[str, Dict[str, Any]] = {}
        self.imeis: Dict[str, Dict[str, Any]] = {}
        self.tmsis: Dict[str, Dict[str, Any]] = {}
        self.tmsi_imsi_map: Dict[str, TmsiMapping] = {}

        # Per-channel session tracking: channel_key -> {imsi, tmsi, ciphered, last_ts}
        self._channel_ctx: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {"imsi": "", "tmsi": "", "ciphered": False, "last_ts": 0.0}
        )
        # Global recent context fallback when GSMTAP channel fields are absent (e.g., Abis)
        self._last_imsi: Tuple[str, float] = ("", 0.0)
        self._last_tmsi: Tuple[str, float] = ("", 0.0)

        # Module 2: Call Metadata
        self.calls: List[CallRecord] = []

        # Module 3: SMS
        self.sms_messages: List[SmsRecord] = []

        # Module 4: Ciphering Audit
        self.cipher_events: List[CipherEvent] = []

        # Module 5: Authentication Vectors (RAND / SRES)
        self.auth_vectors: List[AuthVector] = []
        self._pending_auth: Dict[str, List[AuthVector]] = defaultdict(list)
        self._rand_occurrences: Dict[str, List[Tuple[str, float]]] = defaultdict(list)

        # Module 6: Cell Towers & Anomaly Tracking
        self.cell_towers: Dict[Tuple[str, str, str, str, str], CellTower] = {}
        self._lac_timeline: List[Tuple[float, str, str, str]] = []  # (epoch, frame, lac, cell_id)
        self._arfcn_cells: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
        self._unencrypted_imsi_reqs: List[Tuple[str, str, str]] = []  # (frame, ts, channel)
        self.alerts: List[Alert] = []

    @staticmethod
    def _normalize_arfcn(raw: str) -> str:
        val = parse_int_auto(raw)
        if val is None:
            return raw.strip()
        return str(val & 0x3FFF)

    def _get_channel_key(self, row: Dict[str, str]) -> str:
        arfcn_raw = row.get("gsmtap.arfcn", "").split("|")[0].strip()
        arfcn = self._normalize_arfcn(arfcn_raw) if arfcn_raw else ""
        ts = row.get("gsmtap.timeslot", "").split("|")[0].strip()
        sub = row.get("gsmtap.sub_slot", "").split("|")[0].strip()
        if arfcn or ts:
            return f"ARFCN:{arfcn or '?'}/TS:{ts or '?'}/SS:{sub or '0'}"
        return "GLOBAL"

    def _active_subscriber(self, ch_key: str, epoch: float) -> str:
        ctx = self._channel_ctx[ch_key]
        if ctx["imsi"]:
            return f"IMSI:{ctx['imsi']}"
        if ctx["tmsi"]:
            mapped = self.tmsi_imsi_map.get(ctx["tmsi"])
            if mapped:
                return f"TMSI:{ctx['tmsi']} (IMSI:{mapped.imsi})"
            return f"TMSI:{ctx['tmsi']}"
        if self._last_imsi[0] and abs(epoch - self._last_imsi[1]) <= 15.0:
            return f"IMSI:{self._last_imsi[0]}"
        return ""

    def process_row(self, row: Dict[str, str]) -> None:
        self.total_frames += 1

        frame = row.get("frame.number", str(self.total_frames)).strip()
        epoch_str = row.get("frame.time_epoch", "").strip()
        ts_str = format_timestamp(epoch_str)
        try:
            epoch = float(epoch_str) if epoch_str else float(self.total_frames)
        except ValueError:
            epoch = float(self.total_frames)

        ch_key = self._get_channel_key(row)
        ctx = self._channel_ctx[ch_key]

        # Reset stale channel session state after 30s of inactivity
        if ctx["last_ts"] and (epoch - ctx["last_ts"]) > 30.0:
            ctx["imsi"] = ""
            ctx["tmsi"] = ""
            ctx["ciphered"] = False
        ctx["last_ts"] = epoch

        mm_types = [t for t in (parse_int_auto(x) for x in split_agg(row.get("gsm_a.dtap.msg_mm_type", ""))) if t is not None]
        rr_types = [t for t in (parse_int_auto(x) for x in split_agg(row.get("gsm_a.dtap.msg_rr_type", ""))) if t is not None]
        id_types = [
            t for t in (
                parse_int_auto(x)
                for x in (
                    split_agg(row.get("gsm_a.id_type", ""))
                    + split_agg(row.get("gsm_a.ie.mobileid.type", ""))
                )
            )
            if t is not None
        ]

        # ------------------------------------------------------------------
        # 1. Subscriber & Hardware Identification (IMSI / IMEI / TMSI)
        # ------------------------------------------------------------------
        frame_imsis = split_agg(row.get("e212.imsi", ""))
        frame_imeis = split_agg(row.get("gsm_a.imei", ""))
        frame_imeisvs = split_agg(row.get("gsm_a.imeisv", ""))
        frame_tmsis = [normalize_tmsi(t) for t in split_agg(row.get("gsm_a.tmsi", ""))]

        for imsi in frame_imsis:
            if imsi not in self.imsis:
                self.imsis[imsi] = {"imsi": imsi, "first_frame": frame, "last_frame": frame, "count": 0}
            self.imsis[imsi]["last_frame"] = frame
            self.imsis[imsi]["count"] += 1
            ctx["imsi"] = imsi
            self._last_imsi = (imsi, epoch)

            # Retroactive correlation: if channel had an old TMSI and MS just sent Identity Response (IMSI)
            if 0x19 in mm_types and ctx["tmsi"] and ctx["tmsi"] not in self.tmsi_imsi_map:
                self.tmsi_imsi_map[ctx["tmsi"]] = TmsiMapping(
                    tmsi=ctx["tmsi"],
                    imsi=imsi,
                    frame=frame,
                    timestamp=ts_str,
                    source_message="Identity Response (IMSI) following TMSI session",
                    confidence="HIGH" if ch_key != "GLOBAL" else "MEDIUM",
                )

        for imei_val, kind in [(v, "IMEI") for v in frame_imeis] + [(v, "IMEISV") for v in frame_imeisvs]:
            if imei_val not in self.imeis:
                self.imeis[imei_val] = {
                    "value": imei_val,
                    "type": kind,
                    "tac": re.sub(r"\D", "", imei_val)[:8],
                    "vendor": lookup_tac_vendor(imei_val),
                    "first_frame": frame,
                    "count": 0,
                }
            self.imeis[imei_val]["count"] += 1

        for tmsi in frame_tmsis:
            if tmsi not in self.tmsis:
                self.tmsis[tmsi] = {"tmsi": tmsi, "first_frame": frame, "last_frame": frame, "count": 0}
            self.tmsis[tmsi]["last_frame"] = frame
            self.tmsis[tmsi]["count"] += 1

            # Correlate TMSI Reallocation Command (0x1A) & Location Updating Accept (0x02)
            is_lu_accept = 0x02 in mm_types
            is_tmsi_realloc = 0x1A in mm_types

            if is_lu_accept or is_tmsi_realloc:
                src_msg = "TMSI Reallocation Command" if is_tmsi_realloc else "Location Updating Accept"
                matched_imsi = ""
                confidence = "LOW"
                if frame_imsis:
                    matched_imsi = frame_imsis[0]
                    confidence = "HIGH"
                elif ctx["imsi"]:
                    matched_imsi = ctx["imsi"]
                    confidence = "HIGH" if ch_key != "GLOBAL" else "MEDIUM"
                elif self._last_imsi[0] and abs(epoch - self._last_imsi[1]) <= 10.0:
                    matched_imsi = self._last_imsi[0]
                    confidence = "MEDIUM"

                if matched_imsi:
                    self.tmsi_imsi_map[tmsi] = TmsiMapping(
                        tmsi=tmsi,
                        imsi=matched_imsi,
                        frame=frame,
                        timestamp=ts_str,
                        source_message=src_msg,
                        confidence=confidence,
                    )
            elif frame_imsis and tmsi not in self.tmsi_imsi_map:
                self.tmsi_imsi_map[tmsi] = TmsiMapping(
                    tmsi=tmsi,
                    imsi=frame_imsis[0],
                    frame=frame,
                    timestamp=ts_str,
                    source_message="Same-frame co-occurrence",
                    confidence="HIGH",
                )

            ctx["tmsi"] = tmsi
            self._last_tmsi = (tmsi, epoch)

        # ------------------------------------------------------------------
        # 2. BCD Call Metadata Decoder
        # ------------------------------------------------------------------
        clg_raw = split_agg(row.get("gsm_a.dtap.clg_party_bcd_num", ""))
        cld_raw = split_agg(row.get("gsm_a.dtap.cld_party_bcd_num", ""))
        msisdn_raw = split_agg(row.get("e164.msisdn", ""))

        if clg_raw or cld_raw or msisdn_raw:
            clg_dec, clg_src = decode_party_number(clg_raw[0]) if clg_raw else ("", "none")
            cld_dec, cld_src = decode_party_number(cld_raw[0]) if cld_raw else ("", "none")
            msisdn_dec, msisdn_src = decode_party_number(msisdn_raw[0]) if msisdn_raw else ("", "none")
            decoders = sorted({s for s in (clg_src, cld_src, msisdn_src) if s != "none"})
            self.calls.append(
                CallRecord(
                    frame=frame,
                    timestamp=ts_str,
                    calling_number=clg_dec,
                    called_number=cld_dec,
                    msisdn=msisdn_dec,
                    decoder=",".join(decoders) or "tshark",
                    imsi_or_tmsi=self._active_subscriber(ch_key, epoch),
                )
            )

        # ------------------------------------------------------------------
        # 3. SMS PDU Extraction & 7-Bit Alphabet Fallback Decoder
        # ------------------------------------------------------------------
        sms_oa = row.get("gsm_sms.tp-oa", "").strip()
        sms_da = row.get("gsm_sms.tp-da", "").strip()
        sms_scts = row.get("gsm_sms.tp-scts", "").strip()
        sms_text_raw = row.get("gsm_sms.sms_text", "").strip()
        sms_ud_raw = row.get("gsm_sms.tp-ud", "").strip()
        sms_dcs = row.get("gsm_sms.tp-dcs", "").split("|")[0].strip()
        sms_udl = row.get("gsm_sms.tp-udl", "").split("|")[0].strip()
        sms_udhi = row.get("gsm_sms.tp-udhi", "").split("|")[0].strip()

        if any((sms_oa, sms_da, sms_scts, sms_text_raw, sms_ud_raw)):
            decoded_text, sms_dec = decode_sms_payload(
                tshark_text=sms_text_raw,
                raw_tp_ud=sms_ud_raw,
                dcs_raw=sms_dcs,
                udl_raw=sms_udl,
                udhi_raw=sms_udhi,
            )
            oa_clean = decode_party_number(sms_oa.split("|")[0])[0] if sms_oa else ""
            da_clean = decode_party_number(sms_da.split("|")[0])[0] if sms_da else ""
            self.sms_messages.append(
                SmsRecord(
                    frame=frame,
                    timestamp=ts_str,
                    sender=oa_clean,
                    recipient=da_clean,
                    scts=sms_scts.split("|")[0].strip(),
                    text=decoded_text.replace("\r", "\\r").replace("\n", "\\n"),
                    decoder=sms_dec,
                )
            )

        # ------------------------------------------------------------------
        # 4. Ciphering & Encryption Audit (A5/0, A5/1, A5/2, A5/3+)
        # ------------------------------------------------------------------
        sc_vals = [v for v in (parse_int_auto(x) for x in split_agg(row.get("gsm_a.rr.sc", ""))) if v is not None]
        alg_vals = [v for v in (parse_int_auto(x) for x in split_agg(row.get("gsm_a.rr.alg_id", ""))) if v is not None]

        if 0x35 in rr_types or sc_vals or alg_vals:
            sc = sc_vals[0] if sc_vals else (1 if alg_vals else 0)
            alg_id = alg_vals[0] if alg_vals else None

            if sc == 0:
                alg_name = "A5/0 (No Encryption / Cleartext)"
                status = "CRITICAL"
                ctx["ciphered"] = False
                self.alerts.append(
                    Alert(
                        severity="CRITICAL",
                        category="CIPHERING",
                        frame=frame,
                        timestamp=ts_str,
                        summary="Cleartext A5/0 Cipher Mode Command detected",
                        details=f"Cipher Mode Command set SC=0 (unencrypted) on {ch_key}. Strong indicator of downgrade/IMSI-catcher or insecure network.",
                    )
                )
            else:
                alg_name = A5_ALGORITHMS.get(alg_id, f"Unknown(alg_id={alg_id})") if alg_id is not None else "Unknown"
                ctx["ciphered"] = True
                if alg_id == 1:  # A5/2
                    status = "CRITICAL"
                    self.alerts.append(
                        Alert(
                            severity="CRITICAL",
                            category="CIPHERING",
                            frame=frame,
                            timestamp=ts_str,
                            summary="Deprecated A5/2 cipher downgrade detected",
                            details=f"Cipher Mode Command selected A5/2 (broken in milliseconds) on {ch_key}.",
                        )
                    )
                elif alg_id == 0:  # A5/1
                    status = "WARNING"
                    self.alerts.append(
                        Alert(
                            severity="HIGH",
                            category="CIPHERING",
                            frame=frame,
                            timestamp=ts_str,
                            summary="Weak legacy A5/1 ciphering in use",
                            details=f"Cipher Mode Command selected A5/1 on {ch_key}; vulnerable to time-memory trade-off cryptanalysis.",
                        )
                    )
                else:
                    status = "OK"

            self.cipher_events.append(
                CipherEvent(
                    frame=frame,
                    timestamp=ts_str,
                    sc=sc,
                    algorithm=alg_name,
                    status=status,
                    channel=ch_key,
                    subscriber=self._active_subscriber(ch_key, epoch),
                )
            )

        # ------------------------------------------------------------------
        # 5. Authentication Vector Extraction (RAND / SRES)
        # ------------------------------------------------------------------
        rands = [normalize_hex(r) for r in split_agg(row.get("gsm_a.dtap.rand", "")) if normalize_hex(r)]
        sress = [normalize_hex(s) for s in split_agg(row.get("gsm_a.dtap.sres", "")) if normalize_hex(s)]

        for rand_val in rands:
            vec = AuthVector(
                req_frame=frame,
                resp_frame="",
                timestamp=ts_str,
                rand=rand_val,
                sres="",
                subscriber=self._active_subscriber(ch_key, epoch),
            )
            self.auth_vectors.append(vec)
            self._pending_auth[ch_key].append(vec)
            self._rand_occurrences[rand_val].append((frame, epoch))

        for sres_val in sress:
            matched_vec: Optional[AuthVector] = None
            if self._pending_auth[ch_key]:
                matched_vec = self._pending_auth[ch_key].pop(0)
            else:
                # Fallback across channels if uplink/downlink ARFCN bits differ
                for pending_list in self._pending_auth.values():
                    if pending_list:
                        matched_vec = pending_list.pop(0)
                        break

            if matched_vec is not None:
                matched_vec.resp_frame = frame
                matched_vec.sres = sres_val
                if not matched_vec.subscriber:
                    matched_vec.subscriber = self._active_subscriber(ch_key, epoch)
            else:
                self.auth_vectors.append(
                    AuthVector(
                        req_frame="",
                        resp_frame=frame,
                        timestamp=ts_str,
                        rand="",
                        sres=sres_val,
                        subscriber=self._active_subscriber(ch_key, epoch),
                    )
                )

        # ------------------------------------------------------------------
        # 6. Cell Tower Fingerprinting & Unencrypted Identity Request Tracking
        # ------------------------------------------------------------------
        if 0x18 in mm_types and 1 in id_types and not ctx["ciphered"]:
            self._unencrypted_imsi_reqs.append((frame, ts_str, ch_key))

        mccs = split_agg(row.get("e212.mcc", ""))
        mncs = split_agg(row.get("e212.mnc", ""))
        lacs = split_agg(row.get("gsm_a.lac", ""))
        cell_ids = split_agg(row.get("gsm_a.bssmap.cell_ci", "")) or split_agg(row.get("gsm_a.rr.cell_id", ""))
        arfcns = split_agg(row.get("gsmtap.arfcn", ""))

        if any((mccs, mncs, lacs, cell_ids)):
            mcc = mccs[0] if mccs else "-"
            mnc = mncs[0] if mncs else "-"
            lac_raw = lacs[0] if lacs else "-"
            ci_raw = cell_ids[0] if cell_ids else "-"
            arfcn = self._normalize_arfcn(arfcns[0]) if arfcns else "-"

            lac_int = parse_int_auto(lac_raw) if lac_raw != "-" else None
            ci_int = parse_int_auto(ci_raw) if ci_raw != "-" else None
            lac_fmt = f"{lac_int} (0x{lac_int:04X})" if lac_int is not None else lac_raw
            ci_fmt = f"{ci_int} (0x{ci_int:04X})" if ci_int is not None else ci_raw

            tower_key = (mcc, mnc, lac_fmt, ci_fmt, arfcn)
            if tower_key not in self.cell_towers:
                self.cell_towers[tower_key] = CellTower(
                    mcc=mcc,
                    mnc=mnc,
                    lac=lac_fmt,
                    cell_id=ci_fmt,
                    arfcn=arfcn,
                    first_seen_frame=frame,
                    last_seen_frame=frame,
                    packet_count=0,
                )
            self.cell_towers[tower_key].last_seen_frame = frame
            self.cell_towers[tower_key].packet_count += 1

            if lac_int is not None:
                self._lac_timeline.append((epoch, frame, lac_fmt, ci_fmt))
            if arfcn != "-" and (lac_fmt != "-" or ci_fmt != "-"):
                self._arfcn_cells[arfcn].add((lac_fmt, ci_fmt))

    def finalize_anomalies(self) -> None:
        """Run cross-frame heuristic detectors after the single-pass stream ends."""
        # 1. Replayed / Duplicate RAND Detection (COMP128 Collision / SIM Cloning)
        replayed_rands: Set[str] = set()
        for rand_val, occurrences in self._rand_occurrences.items():
            if len(occurrences) > 1:
                replayed_rands.add(rand_val)
                frames = ", ".join(f"#{f}" for f, _ in occurrences[:8])
                if len(occurrences) > 8:
                    frames += f" (+{len(occurrences) - 8} more)"
                first_frame, first_ep = occurrences[0]
                self.alerts.append(
                    Alert(
                        severity="CRITICAL",
                        category="AUTH_REPLAY",
                        frame=first_frame,
                        timestamp=format_timestamp(str(first_ep)),
                        summary=f"Duplicate/Replayed RAND challenge detected ({len(occurrences)}x)",
                        details=(
                            f"RAND {rand_val} appeared in frames {frames}. "
                            "Repeated RAND challenges are a primary indicator of active SIM cloning "
                            "or COMP128 collision harvesting."
                        ),
                    )
                )

        for vec in self.auth_vectors:
            if vec.rand and vec.rand in replayed_rands:
                vec.replayed = True

        # 2. Repeated Unencrypted Identity Request (IMSI)
        if len(self._unencrypted_imsi_reqs) >= 2:
            frames_str = ", ".join(f"#{f}" for f, _, _ in self._unencrypted_imsi_reqs[:8])
            first_f, first_ts, _ = self._unencrypted_imsi_reqs[0]
            self.alerts.append(
                Alert(
                    severity="CRITICAL",
                    category="IMSI_CATCHER",
                    frame=first_f,
                    timestamp=first_ts,
                    summary=f"Repeated unencrypted Identity Request (IMSI) ({len(self._unencrypted_imsi_reqs)}x)",
                    details=(
                        f"Observed {len(self._unencrypted_imsi_reqs)} cleartext IMSI requests in frames "
                        f"{frames_str}. Active IMSI-catchers force subscribers to reveal permanent IMSIs."
                    ),
                )
            )
        elif len(self._unencrypted_imsi_reqs) == 1:
            first_f, first_ts, ch = self._unencrypted_imsi_reqs[0]
            self.alerts.append(
                Alert(
                    severity="MEDIUM",
                    category="IMSI_CATCHER",
                    frame=first_f,
                    timestamp=first_ts,
                    summary="Unencrypted Identity Request (IMSI) observed",
                    details=f"Cleartext IMSI request on {ch} before ciphering activation (may occur on initial attach or rogue BTS).",
                )
            )

        # 3. Suspicious LAC / Test PLMN Fingerprints
        flagged_lacs: Set[str] = set()
        flagged_plmns: Set[Tuple[str, str]] = set()
        for tower in self.cell_towers.values():
            if tower.lac != "-" and tower.lac not in flagged_lacs:
                lac_num = parse_int_auto(tower.lac.split()[0])
                if lac_num in SUSPICIOUS_LACS:
                    flagged_lacs.add(tower.lac)
                    self.alerts.append(
                        Alert(
                            severity="HIGH",
                            category="CELL_ANOMALY",
                            frame=tower.first_seen_frame,
                            timestamp="",
                            summary=f"Reserved/suspicious LAC value {tower.lac}",
                            details=(
                                f"Cell MCC={tower.mcc} MNC={tower.mnc} CI={tower.cell_id} ARFCN={tower.arfcn} "
                                "broadcasts a reserved/default LAC frequently used by rogue or lab BTS deployments."
                            ),
                        )
                    )
            if (tower.mcc, tower.mnc) in {("001", "01"), ("001", "001"), ("1", "1")} and (tower.mcc, tower.mnc) not in flagged_plmns:
                flagged_plmns.add((tower.mcc, tower.mnc))
                self.alerts.append(
                    Alert(
                        severity="HIGH",
                        category="CELL_ANOMALY",
                        frame=tower.first_seen_frame,
                        timestamp="",
                        summary=f"Test PLMN ({tower.mcc}-{tower.mnc}) detected",
                        details="MCC 001 / MNC 01 is the 3GPP test network identifier commonly seen on SDR/OpenBTS rogue base stations.",
                    )
                )

        # 4. Rapidly Shifting LAC / Cell ID Oscillation
        lac_changes = 0
        prev_lac = ""
        change_frames: List[str] = []
        distinct_lacs: Set[str] = set()
        for ep, fr, lac_fmt, _ci in self._lac_timeline:
            distinct_lacs.add(lac_fmt)
            if prev_lac and lac_fmt != prev_lac:
                lac_changes += 1
                change_frames.append(f"#{fr}")
            prev_lac = lac_fmt

        if lac_changes >= 3 or len(distinct_lacs) >= 4:
            self.alerts.append(
                Alert(
                    severity="HIGH",
                    category="CELL_ANOMALY",
                    frame=self._lac_timeline[0][1] if self._lac_timeline else "-",
                    timestamp=format_timestamp(str(self._lac_timeline[0][0])) if self._lac_timeline else "",
                    summary=f"Rapidly shifting LAC values ({len(distinct_lacs)} unique LACs, {lac_changes} transitions)",
                    details=(
                        f"Frequent LAC churn detected at frames {', '.join(change_frames[:8])}. "
                        "Rogue BTS nodes often spoof adjacent LACs to force immediate Location Updating."
                    ),
                )
            )

        # 5. Single ARFCN Advertising Multiple Conflicting LAC/Cell IDs
        for arfcn, pairs in self._arfcn_cells.items():
            # Ignore entries with missing CI if LAC is identical
            concrete = {(l, c) for (l, c) in pairs if l != "-" and c != "-"}
            if len(concrete) >= 2:
                pair_desc = ", ".join(f"LAC={l}/CI={c}" for l, c in sorted(concrete)[:5])
                self.alerts.append(
                    Alert(
                        severity="HIGH",
                        category="IMSI_CATCHER",
                        frame="-",
                        timestamp="",
                        summary=f"ARFCN {arfcn} advertised multiple LAC/Cell IDs ({len(concrete)})",
                        details=f"Conflicting cell identities on ARFCN {arfcn}: {pair_desc}.",
                    )
                )

        # Sort alerts by severity priority
        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        self.alerts.sort(key=lambda a: (sev_rank.get(a.severity, 9), parse_int_auto(a.frame) or 0))

    def build_report_dict(self, alerts_only: bool = False) -> Dict[str, Any]:
        weak_ciphers = [asdict(c) for c in self.cipher_events if c.status != "OK"]
        meta = {
            "source_file": self.pcap_file,
            "analyzed_frames": self.total_frames,
            "alerts_only": alerts_only,
            "alert_counts": dict(Counter(a.severity for a in self.alerts)),
        }
        if alerts_only:
            return {
                "metadata": meta,
                "security_alerts": [asdict(a) for a in self.alerts],
                "weak_cipher_events": weak_ciphers,
            }

        return {
            "metadata": meta,
            "subscribers": {
                "imsis": list(self.imsis.values()),
                "imeis": list(self.imeis.values()),
                "tmsis": list(self.tmsis.values()),
                "tmsi_imsi_correlations": [asdict(m) for m in self.tmsi_imsi_map.values()],
            },
            "call_metadata": [asdict(c) for c in self.calls],
            "sms_messages": [asdict(s) for s in self.sms_messages],
            "cipher_audit": [asdict(c) for c in self.cipher_events],
            "auth_vectors": [asdict(v) for v in self.auth_vectors],
            "cell_towers": [asdict(t) for t in self.cell_towers.values()],
            "security_alerts": [asdict(a) for a in self.alerts],
        }


# ==============================================================================
# Output Formatters (Terminal Tables, JSON, CSV)
# ==============================================================================

class ReportFormatter:
    """Renders GSM forensics findings to terminal tables, JSON, or CSV."""

    def __init__(self, use_color: Optional[bool] = None) -> None:
        if use_color is None:
            self.use_color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        else:
            self.use_color = use_color

    def _c(self, text: str, code: str) -> str:
        if not self.use_color:
            return text
        return f"\033[{code}m{text}\033[0m"

    def _sev_badge(self, sev: str) -> str:
        colors = {
            "CRITICAL": "1;31",
            "HIGH": "31",
            "WARNING": "33",
            "MEDIUM": "33",
            "LOW": "36",
            "OK": "32",
        }
        return self._c(sev, colors.get(sev, "0"))

    @staticmethod
    def _strip_ansi(s: str) -> str:
        return re.sub(r"\033\[[0-9;]*m", "", s)

    def _render_table(self, title: str, headers: List[str], rows: List[List[str]], max_col: int = 48) -> str:
        out: List[str] = []
        out.append(self._c(f"\n=== {title} ({len(rows)}) ===", "1;34"))
        if not rows:
            out.append("  (none)")
            return "\n".join(out)

        clipped_rows: List[List[str]] = []
        for r in rows:
            clipped = []
            for cell in r:
                raw = str(cell)
                plain = self._strip_ansi(raw)
                if len(plain) > max_col:
                    # Truncate plain text safely
                    clipped.append(plain[: max_col - 3] + "...")
                else:
                    clipped.append(raw)
            clipped_rows.append(clipped)

        widths = [len(h) for h in headers]
        for r in clipped_rows:
            for i, cell in enumerate(r):
                widths[i] = max(widths[i], len(self._strip_ansi(cell)))

        sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

        def fmt_row(cols: List[str]) -> str:
            parts = []
            for i, col in enumerate(cols):
                pad = widths[i] - len(self._strip_ansi(col))
                parts.append(f" {col}{' ' * pad} ")
            return "|" + "|".join(parts) + "|"

        out.append(sep)
        out.append(fmt_row([self._c(h, "1") for h in headers]))
        out.append(sep)
        for r in clipped_rows:
            out.append(fmt_row(r))
        out.append(sep)
        return "\n".join(out)

    def render_table_report(self, engine: GSMForensicsEngine, alerts_only: bool = False) -> str:
        sections: List[str] = []
        banner = (
            f"GSM FORENSICS REPORT | File: {engine.pcap_file} | "
            f"GSM Frames Analyzed: {engine.total_frames} | "
            f"Alerts: {len(engine.alerts)}"
        )
        sections.append(self._c("=" * len(banner), "1;36"))
        sections.append(self._c(banner, "1;36"))
        sections.append(self._c("=" * len(banner), "1;36"))

        if not alerts_only:
            # 1. Subscribers & Hardware
            sections.append(
                self._render_table(
                    "Unique IMSIs",
                    ["IMSI", "First Frame", "Last Frame", "Occurrences"],
                    [[v["imsi"], v["first_frame"], v["last_frame"], str(v["count"])] for v in engine.imsis.values()],
                )
            )
            sections.append(
                self._render_table(
                    "Unique IMEIs / IMEISVs (TAC Vendor Lookup)",
                    ["Value", "Type", "TAC", "Vendor / Model", "First Frame", "Count"],
                    [
                        [v["value"], v["type"], v["tac"], v["vendor"], v["first_frame"], str(v["count"])]
                        for v in engine.imeis.values()
                    ],
                )
            )
            sections.append(
                self._render_table(
                    "Unique TMSIs & IMSI Correlations",
                    ["TMSI", "Correlated IMSI", "Source Message", "Confidence", "Frames"],
                    [
                        [
                            t["tmsi"],
                            engine.tmsi_imsi_map[t["tmsi"]].imsi if t["tmsi"] in engine.tmsi_imsi_map else "-",
                            engine.tmsi_imsi_map[t["tmsi"]].source_message if t["tmsi"] in engine.tmsi_imsi_map else "-",
                            engine.tmsi_imsi_map[t["tmsi"]].confidence if t["tmsi"] in engine.tmsi_imsi_map else "-",
                            f"{t['first_frame']}..{t['last_frame']} ({t['count']}x)",
                        ]
                        for t in engine.tmsis.values()
                    ],
                )
            )

            # 2. BCD Call Metadata
            sections.append(
                self._render_table(
                    "Call Metadata (BCD Decoded)",
                    ["Frame", "Timestamp (UTC)", "Calling Party", "Called Party", "MSISDN", "Decoder", "Subscriber"],
                    [
                        [c.frame, c.timestamp, c.calling_number or "-", c.called_number or "-", c.msisdn or "-", c.decoder, c.imsi_or_tmsi or "-"]
                        for c in engine.calls
                    ],
                )
            )

            # 3. SMS Messages
            sections.append(
                self._render_table(
                    "Extracted SMS PDUs",
                    ["Frame", "Timestamp (UTC)", "Sender (TP-OA)", "Recipient (TP-DA)", "SCTS", "Decoder", "Message Text"],
                    [
                        [s.frame, s.timestamp, s.sender or "-", s.recipient or "-", s.scts or "-", s.decoder, s.text or "-"]
                        for s in engine.sms_messages
                    ],
                    max_col=64,
                )
            )

            # 4. Ciphering Audit
            sections.append(
                self._render_table(
                    "Ciphering & Encryption Audit",
                    ["Frame", "Timestamp (UTC)", "SC", "Algorithm", "Status", "Channel", "Subscriber"],
                    [
                        [c.frame, c.timestamp, str(c.sc), c.algorithm, self._sev_badge(c.status), c.channel, c.subscriber or "-"]
                        for c in engine.cipher_events
                    ],
                )
            )

            # 5. Auth Vectors
            sections.append(
                self._render_table(
                    "Authentication Vectors (RAND / SRES)",
                    ["Req Frame", "Resp Frame", "Timestamp (UTC)", "RAND (128-bit)", "SRES (32-bit)", "Replayed", "Subscriber"],
                    [
                        [
                            v.req_frame or "-",
                            v.resp_frame or "-",
                            v.timestamp,
                            v.rand or "-",
                            v.sres or "-",
                            self._sev_badge("CRITICAL") if v.replayed else self._sev_badge("OK"),
                            v.subscriber or "-",
                        ]
                        for v in engine.auth_vectors
                    ],
                )
            )

            # 6. Cell Towers
            sections.append(
                self._render_table(
                    "Cell Tower Fingerprints",
                    ["MCC", "MNC", "LAC", "Cell ID", "ARFCN", "Frames", "Packets"],
                    [
                        [t.mcc, t.mnc, t.lac, t.cell_id, t.arfcn, f"{t.first_seen_frame}..{t.last_seen_frame}", str(t.packet_count)]
                        for t in engine.cell_towers.values()
                    ],
                )
            )
        else:
            # Alerts-only mode: include weak ciphering events + anomaly summary
            weak_ciphers = [c for c in engine.cipher_events if c.status != "OK"]
            sections.append(
                self._render_table(
                    "Weak / Cleartext Ciphering Events",
                    ["Frame", "Timestamp (UTC)", "SC", "Algorithm", "Status", "Channel", "Subscriber"],
                    [
                        [c.frame, c.timestamp, str(c.sc), c.algorithm, self._sev_badge(c.status), c.channel, c.subscriber or "-"]
                        for c in weak_ciphers
                    ],
                )
            )

        # Always show Security Anomalies & IMSI-Catcher Heuristic Summary
        sections.append(
            self._render_table(
                "IMSI-Catcher / Rogue BTS & Security Anomaly Summary",
                ["Severity", "Category", "Frame", "Summary", "Details"],
                [
                    [self._sev_badge(a.severity), a.category, a.frame, a.summary, a.details]
                    for a in engine.alerts
                ],
                max_col=72,
            )
        )
        return "\n".join(sections)

    @staticmethod
    def render_json_report(engine: GSMForensicsEngine, alerts_only: bool = False) -> str:
        return json.dumps(engine.build_report_dict(alerts_only=alerts_only), indent=2, ensure_ascii=False)

    @staticmethod
    def render_csv_report(engine: GSMForensicsEngine, alerts_only: bool = False) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["section", "frame", "timestamp", "severity", "field_1", "field_2", "field_3", "field_4", "details"])

        if not alerts_only:
            for v in engine.imsis.values():
                writer.writerow(["IMSI", v["first_frame"], "", "INFO", v["imsi"], v["last_frame"], v["count"], "", ""])
            for v in engine.imeis.values():
                writer.writerow(["IMEI", v["first_frame"], "", "INFO", v["value"], v["type"], v["tac"], v["vendor"], f"count={v['count']}"])
            for t in engine.tmsis.values():
                m = engine.tmsi_imsi_map.get(t["tmsi"])
                writer.writerow([
                    "TMSI", t["first_frame"], m.timestamp if m else "", "INFO",
                    t["tmsi"], m.imsi if m else "", m.source_message if m else "", m.confidence if m else "",
                    f"last_frame={t['last_frame']};count={t['count']}",
                ])
            for c in engine.calls:
                writer.writerow(["CALL", c.frame, c.timestamp, "INFO", c.calling_number, c.called_number, c.msisdn, c.decoder, c.imsi_or_tmsi])
            for s in engine.sms_messages:
                writer.writerow(["SMS", s.frame, s.timestamp, "INFO", s.sender, s.recipient, s.scts, s.decoder, s.text])
            for c in engine.cipher_events:
                writer.writerow(["CIPHER", c.frame, c.timestamp, c.status, c.algorithm, f"SC={c.sc}", c.channel, c.subscriber, ""])
            for v in engine.auth_vectors:
                writer.writerow(["AUTH_VECTOR", v.req_frame or v.resp_frame, v.timestamp, "CRITICAL" if v.replayed else "INFO", v.rand, v.sres, f"resp={v.resp_frame}", v.subscriber, f"replayed={v.replayed}"])
            for t in engine.cell_towers.values():
                writer.writerow(["CELL_TOWER", t.first_seen_frame, "", "INFO", t.mcc, t.mnc, t.lac, t.cell_id, f"ARFCN={t.arfcn};pkts={t.packet_count}"])
        else:
            for c in engine.cipher_events:
                if c.status != "OK":
                    writer.writerow(["WEAK_CIPHER", c.frame, c.timestamp, c.status, c.algorithm, f"SC={c.sc}", c.channel, c.subscriber, ""])

        for a in engine.alerts:
            writer.writerow(["ALERT", a.frame, a.timestamp, a.severity, a.category, a.summary, "", "", a.details])

        return buf.getvalue()


# ==============================================================================
# Entrypoint
# ==============================================================================

def main() -> int:
    if len(sys.argv) < 4:
        sys.stderr.write("[ERROR] Internal invocation error: expected <format> <alerts_only> <pcap_file>\n")
        return 1

    output_format = sys.argv[1]
    alerts_only = sys.argv[2].lower() == "true"
    pcap_file = sys.argv[3]

    engine = GSMForensicsEngine(pcap_file=pcap_file)

    # Read tab-separated tshark stream with dynamic header mapping
    csv.field_size_limit(10 * 1024 * 1024)
    reader = csv.DictReader(sys.stdin, delimiter="\t", quoting=csv.QUOTE_NONE)
    if reader.fieldnames:
        for row in reader:
            # Handle any missing keys safely if a line is truncated
            clean_row = {k: (v if v is not None else "") for k, v in row.items() if k is not None}
            engine.process_row(clean_row)

    engine.finalize_anomalies()
    formatter = ReportFormatter()

    if output_format == "json":
        print(formatter.render_json_report(engine, alerts_only=alerts_only))
    elif output_format == "csv":
        sys.stdout.write(formatter.render_csv_report(engine, alerts_only=alerts_only))
    else:
        print(formatter.render_table_report(engine, alerts_only=alerts_only))

    return 0


if __name__ == "__main__":
    sys.exit(main())
PYEOF

# ---------------------- Single-Pass tshark Execution --------------------------
# Extract all required GSM signaling, subscriber, call, SMS, ciphering,
# authentication, and cell tower fields in ONE pass over the capture file.
DISPLAY_FILTER="gsm_a || gsm_sms || gsmtap || e212 || e164"

TSHARK_FIELDS=(
    -e frame.number
    -e frame.time_epoch
    -e gsmtap.arfcn
    -e gsmtap.timeslot
    -e gsmtap.sub_slot
    -e gsm_a.dtap.msg_mm_type
    -e gsm_a.dtap.msg_rr_type
    -e gsm_a.id_type
    -e gsm_a.ie.mobileid.type
    -e e212.imsi
    -e gsm_a.imei
    -e gsm_a.imeisv
    -e gsm_a.tmsi
    -e gsm_a.dtap.clg_party_bcd_num
    -e gsm_a.dtap.cld_party_bcd_num
    -e e164.msisdn
    -e gsm_sms.tp-oa
    -e gsm_sms.tp-da
    -e gsm_sms.tp-scts
    -e gsm_sms.sms_text
    -e gsm_sms.tp-ud
    -e gsm_sms.tp-dcs
    -e gsm_sms.tp-udl
    -e gsm_sms.tp-udhi
    -e gsm_a.rr.sc
    -e gsm_a.rr.alg_id
    -e gsm_a.dtap.rand
    -e gsm_a.dtap.sres
    -e e212.mcc
    -e e212.mnc
    -e gsm_a.lac
    -e gsm_a.bssmap.cell_ci
    -e gsm_a.rr.cell_id
)

set +e
tshark -n \
    -r "$PCAP_FILE" \
    -Y "$DISPLAY_FILTER" \
    -T fields \
    -E header=y \
    -E separator=$'\t' \
    -E occurrence=a \
    -E aggregator='|' \
    "${TSHARK_FIELDS[@]}" 2>"$TMP_ERR" \
    | python3 "$TMP_PY" "$OUTPUT_FORMAT" "$ALERTS_ONLY" "$PCAP_FILE"
PIPE_STATUS=("${PIPESTATUS[@]}")
set -e

TSHARK_RC="${PIPE_STATUS[0]}"
PYTHON_RC="${PIPE_STATUS[1]}"

if [[ "$TSHARK_RC" -ne 0 ]]; then
    ERR_MSG="$(cat "$TMP_ERR" 2>/dev/null || true)"
    die "tshark failed (exit ${TSHARK_RC}) while parsing '${PCAP_FILE}': ${ERR_MSG}"
fi

if [[ "$PYTHON_RC" -ne 0 ]]; then
    die "Forensics processor exited with status ${PYTHON_RC}."
fi

exit 0
