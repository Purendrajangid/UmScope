import type { BcdDecodeBreakdown } from './types';

// 3GPP TS 24.008 Mobility Management (MM) Message Types
export const MM_MSG_TYPES: Record<number, string> = {
  0x01: 'IMSI Detach Indication',
  0x02: 'Location Updating Accept',
  0x04: 'Location Updating Reject',
  0x08: 'Location Updating Request',
  0x11: 'Authentication Reject',
  0x12: 'Authentication Request',
  0x14: 'Authentication Response',
  0x18: 'Identity Request',
  0x19: 'Identity Response',
  0x1a: 'TMSI Reallocation Command',
  0x1b: 'TMSI Reallocation Complete',
  0x21: 'CM Service Accept',
  0x22: 'CM Service Reject',
  0x23: 'CM Service Abort',
  0x24: 'CM Service Request',
  0x28: 'CM Re-establishment Request',
};

// 3GPP TS 44.018 Ciphering Algorithm Identifier (when SC == 1)
export const A5_ALGORITHMS: Record<number, string> = {
  0: 'A5/1',
  1: 'A5/2',
  2: 'A5/3',
  3: 'A5/4',
  4: 'A5/5',
  5: 'A5/6',
  6: 'A5/7',
};

// Built-in 8-digit IMEI TAC (Type Allocation Code) vendor dictionary
export const TAC_DATABASE: Record<string, string> = {
  // Apple
  '01300600': 'Apple (iPhone 4S)',
  '01332700': 'Apple (iPhone 5)',
  '35200206': 'Apple (iPhone 5s)',
  '35440606': 'Apple (iPhone 6)',
  '35541507': 'Apple (iPhone 6s)',
  '35916007': 'Apple (iPhone 7)',
  '35674108': 'Apple (iPhone 8)',
  '35485309': 'Apple (iPhone X)',
  '35304210': 'Apple (iPhone 11)',
  '35301111': 'Apple (iPhone 12)',
  '35141222': 'Apple (iPhone 13)',
  '35455188': 'Apple (iPhone 14)',
  '35664971': 'Apple (iPhone 15)',
  // Samsung
  '35186905': 'Samsung (Galaxy S3)',
  '35714105': 'Samsung (Galaxy S4)',
  '35255806': 'Samsung (Galaxy S5)',
  '35966806': 'Samsung (Galaxy S6)',
  '35732807': 'Samsung (Galaxy S7)',
  '35820908': 'Samsung (Galaxy S8)',
  '35569509': 'Samsung (Galaxy S9)',
  '35612510': 'Samsung (Galaxy S10)',
  '35274511': 'Samsung (Galaxy S20)',
  '35412842': 'Samsung (Galaxy S21)',
  '35001688': 'Samsung (Galaxy S22)',
  '35089261': 'Samsung (Galaxy S23)',
  '35328490': 'Samsung (Galaxy A Series)',
  // Google
  '35361607': 'Google (Pixel)',
  '35803508': 'Google (Pixel 2)',
  '35812309': 'Google (Pixel 3)',
  '35293310': 'Google (Pixel 4)',
  '35566011': 'Google (Pixel 5)',
  '35454917': 'Google (Pixel 6)',
  '35365249': 'Google (Pixel 7)',
  '35613982': 'Google (Pixel 8)',
  // Nokia / HMD
  '35197500': 'Nokia (Classic GSM Handset)',
  '35321401': 'Nokia (3310 / Feature Phone)',
  '35481204': 'Nokia (Lumia Series)',
  '35790509': 'HMD Global (Nokia Android)',
  // Motorola
  '35160200': 'Motorola (C118/C123 GSM)',
  '35390705': 'Motorola (Moto G Series)',
  '35547608': 'Motorola (Moto E/G Series)',
  // Xiaomi / Redmi
  '86123404': 'Xiaomi (Redmi Series)',
  '86561204': 'Xiaomi (Mi Series)',
  '86789105': 'Xiaomi (Redmi Note Series)',
  // Huawei
  '86245603': 'Huawei (P Series)',
  '86762103': 'Huawei (Mate Series)',
  '86843204': 'Huawei (P30/P40 Series)',
  // OnePlus
  '86387603': 'OnePlus (OnePlus 5/6)',
  '86891404': 'OnePlus (OnePlus 7/8)',
  '86942105': 'OnePlus (OnePlus 9/10)',
  // Sony
  '35213606': 'Sony Mobile (Xperia Series)',
  '35652809': 'Sony Mobile (Xperia XZ/1)',
  // Cellular Modems / IoT Modules
  '35151305': 'Sierra Wireless (AirPrime Modem)',
  '35265610': 'u-blox (SARA/LARA GSM Module)',
  '86071902': 'SIMCom (SIM800/SIM900 GSM Module)',
  '86110703': 'Quectel (M95/EC25 Cellular Module)',
  '86526304': 'Quectel (BG96/EG25 Cellular Module)',
  '35751805': 'Telit (GL865/LE910 Cellular Module)',
  '01326600': 'Option / Sierra Wireless WWAN',
};

export const RBI_FALLBACK: Record<string, string> = {
  '00': 'Test / Experimental IMEI (RBI 00)',
  '01': 'CTIA Allocated (North America, RBI 01)',
  '10': 'DECT Forum (RBI 10)',
  '30': 'Iridium (RBI 30)',
  '33': 'DGPT / France (RBI 33)',
  '35': 'BABT Allocated (Global/EU, RBI 35)',
  '44': 'BABT Allocated (RBI 44)',
  '45': 'BABT Allocated (RBI 45)',
  '49': 'BZT / Germany (RBI 49)',
  '50': 'BZT / ETS (RBI 50)',
  '51': 'Cetecom ICT (RBI 51)',
  '52': 'Cetecom (RBI 52)',
  '53': 'TUV (RBI 53)',
  '54': 'Phoenix Testlab (RBI 54)',
  '86': 'TAF Allocated (China, RBI 86)',
  '91': 'MSAI Allocated (India, RBI 91)',
  '98': 'BABT Allocated (RBI 98)',
  '99': 'GHA Allocated (Global, RBI 99)',
};

// 3GPP TS 23.038 GSM 7-Bit Default Alphabet (Basic Character Set)
export const GSM7_BASIC: readonly string[] = [
  '@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å',
  'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', '\x1b', 'Æ', 'æ', 'ß', 'É',
  ' ', '!', '"', '#', '¤', '%', '&', "'", '(', ')', '*', '+', ',', '-', '.', '/',
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?',
  '¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
  'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§',
  '¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
  'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
];

export const GSM7_EXT: Record<number, string> = {
  0x0a: '\f',
  0x14: '^',
  0x28: '{',
  0x29: '}',
  0x2f: '\\',
  0x3c: '[',
  0x3d: '~',
  0x3e: ']',
  0x40: '|',
  0x65: '€',
};

const BCD_NIBBLE_MAP: Record<number, string> = {
  0x0: '0', 0x1: '1', 0x2: '2', 0x3: '3',
  0x4: '4', 0x5: '5', 0x6: '6', 0x7: '7',
  0x8: '8', 0x9: '9', 0xa: '*', 0xb: '#',
  0xc: 'a', 0xd: 'b', 0xe: 'c',
};

const TON_LABELS: Record<number, string> = {
  0: 'Unknown (000)',
  1: 'International (001)',
  2: 'National (010)',
  3: 'Network Specific (011)',
  4: 'Dedicated / Short Code (100)',
  5: 'Alphanumeric (101)',
  6: 'Abbreviated (110)',
};

const NPI_LABELS: Record<number, string> = {
  0: 'Unknown (0000)',
  1: 'ISDN / E.164 Telephony (0001)',
  3: 'Data X.121 (0011)',
  4: 'Telex F.69 (0100)',
  8: 'National (1000)',
  9: 'Private (1001)',
};

export function normalizeHex(raw: string): string {
  return raw
    .trim()
    .replace(/0x/gi, '')
    .replace(/[^0-9a-fA-F]/g, '')
    .toLowerCase();
}

export function hexToBytes(raw: string): Uint8Array {
  let hex = normalizeHex(raw);
  if (!hex) return new Uint8Array(0);
  if (hex.length % 2 !== 0) hex += 'f';
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, '0');
  }
  return s;
}

export function parseIntAuto(val: string): number | null {
  const s = val.trim();
  if (!s) return null;
  if (/^0x[0-9a-f]+$/i.test(s)) return parseInt(s, 16);
  if (/^-?\d+$/.test(s)) return parseInt(s, 10);
  if (/^[0-9a-f]+$/i.test(s)) return parseInt(s, 16);
  return null;
}

export function normalizeTmsi(raw: string): string {
  const h = normalizeHex(raw);
  if (!h) return raw.trim();
  return `0x${h.padStart(8, '0')}`;
}

export function formatUtcTimestamp(epochSec: number): string {
  if (!Number.isFinite(epochSec) || epochSec <= 0) return '-';
  const d = new Date(epochSec * 1000);
  if (Number.isNaN(d.getTime())) return '-';
  return d.toISOString().replace('T', ' ');
}

export function validateImeiLuhn(imei: string): boolean | null {
  const digits = imei.replace(/\D/g, '');
  if (digits.length !== 15) return null;
  let sum = 0;
  for (let i = 0; i < 14; i++) {
    let d = Number(digits[i]);
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  const check = (10 - (sum % 10)) % 10;
  return check === Number(digits[14]);
}

export function lookupTacVendor(imeiOrSv: string): {
  tac: string;
  vendor: string;
  rbi: string;
  rbiInfo: string;
  luhnValid: boolean | null;
} {
  const digits = imeiOrSv.replace(/\D/g, '');
  const tac = digits.slice(0, 8);
  const rbi = digits.slice(0, 2);
  const rbiInfo = RBI_FALLBACK[rbi] ?? 'Unmapped Reporting Body';
  const luhnValid = validateImeiLuhn(digits);

  if (digits.length < 8) {
    return { tac, vendor: 'Invalid / Short IMEI (< 8 digits)', rbi, rbiInfo, luhnValid };
  }
  if (TAC_DATABASE[tac]) {
    return { tac, vendor: TAC_DATABASE[tac], rbi, rbiInfo, luhnValid };
  }
  if (RBI_FALLBACK[rbi]) {
    return { tac, vendor: `Unknown TAC ${tac} (${RBI_FALLBACK[rbi]})`, rbi, rbiInfo, luhnValid };
  }
  return { tac, vendor: `Unknown TAC (${tac})`, rbi, rbiInfo, luhnValid };
}

const PRESENTATION_LABELS: Record<number, string> = {
  0: 'Allowed',
  1: 'Restricted (CLIR)',
  2: 'Number Not Available',
  3: 'Reserved',
};

const SCREENING_LABELS: Record<number, string> = {
  0: 'User-provided, not screened',
  1: 'User-provided, verified and passed',
  2: 'User-provided, verified and failed',
  3: 'Network provided',
};

export const CC_MSG_TYPES: Record<number, string> = {
  0x01: 'Alerting',
  0x02: 'Call Proceeding',
  0x03: 'Progress',
  0x05: 'Setup',
  0x07: 'Connect',
  0x08: 'Call Confirmed',
  0x0f: 'Connect Acknowledge',
  0x25: 'Disconnect',
  0x2a: 'Release Complete',
  0x2d: 'Release',
};

export const CC_CAUSE_CODES: Record<number, string> = {
  1: 'Unassigned number',
  16: 'Normal call clearing',
  17: 'User busy',
  18: 'No user responding',
  19: 'No answer from user',
  21: 'Call rejected',
  27: 'Destination out of order',
  31: 'Normal, unspecified',
  34: 'No circuit/channel available',
  41: 'Temporary failure',
};

/**
 * 3GPP TS 24.008 Nibble-Swapping BCD Decoder with optional TON/NPI + Octet 3a handling.
 */
export function decodeBcdDetailed(
  rawHex: string,
  forceTonNpi?: boolean | null
): BcdDecodeBreakdown {
  const octets = hexToBytes(rawHex);
  if (octets.length === 0) {
    return {
      decoded: '',
      tonLabel: '-',
      npiLabel: '-',
      presentationLabel: '-',
      hasTonNpi: false,
      skippedOctet3a: false,
      steps: [],
    };
  }

  let hasTonNpi: boolean;
  if (typeof forceTonNpi === 'boolean') {
    hasTonNpi = forceTonNpi;
  } else {
    const first = octets[0];
    const npi = first & 0x0f;
    const ton = (first >> 4) & 0x07;
    const ext = (first >> 7) & 0x01;
    const knownTonNpi = new Set([0x80, 0x81, 0x90, 0x91, 0xa0, 0xa1, 0xb1, 0xc1, 0xd0]);
    if (octets.length >= 2 && ext === 1 && knownTonNpi.has(first) && ton <= 6) {
      hasTonNpi = true;
    } else if (
      octets.length >= 3 &&
      ext === 0 &&
      (octets[1] & 0x80) === 0x80 &&
      (npi === 0 || npi === 1)
    ) {
      hasTonNpi = true;
    } else {
      hasTonNpi = false;
    }
  }

  let prefix = '';
  let idx = 0;
  let tonLabel = 'Not present (raw BCD digits)';
  let npiLabel = 'Not present';
  let presentationLabel = 'Default';
  let skippedOctet3a = false;

  if (hasTonNpi && octets.length >= 2) {
    const header = octets[0];
    const ext = (header >> 7) & 0x01;
    const ton = (header >> 4) & 0x07;
    const npi = header & 0x0f;
    tonLabel = TON_LABELS[ton] ?? `Reserved (${ton})`;
    npiLabel = NPI_LABELS[npi] ?? `Reserved (${npi})`;
    if (ton === 1) prefix = '+';
    idx = 1;
    if (ext === 0 && idx < octets.length) {
      const pres = (octets[idx] >> 5) & 0x03;
      const screen = octets[idx] & 0x03;
      const presText = PRESENTATION_LABELS[pres] ?? 'Unknown';
      const screenText = SCREENING_LABELS[screen];
      presentationLabel = screenText ? `${presText} (${screenText})` : presText;
      idx += 1;
      skippedOctet3a = true;
    }
  }

  const digits: string[] = [];
  const steps: BcdDecodeBreakdown['steps'] = [];

  for (let i = idx; i < octets.length; i++) {
    const b = octets[i];
    const low = b & 0x0f;
    const high = (b >> 4) & 0x0f;
    let pair = '';

    if (low === 0x0f) {
      steps.push({
        octetHex: b.toString(16).padStart(2, '0').toUpperCase(),
        lowNibble: 'F (pad)',
        highNibble: high.toString(16).toUpperCase(),
        digits: 'STOP',
      });
      break;
    }
    const d1 = BCD_NIBBLE_MAP[low] ?? '?';
    digits.push(d1);
    pair += d1;

    if (high === 0x0f) {
      steps.push({
        octetHex: b.toString(16).padStart(2, '0').toUpperCase(),
        lowNibble: low.toString(16).toUpperCase(),
        highNibble: 'F (pad)',
        digits: pair,
      });
      break;
    }
    const d2 = BCD_NIBBLE_MAP[high] ?? '?';
    digits.push(d2);
    pair += d2;

    steps.push({
      octetHex: b.toString(16).padStart(2, '0').toUpperCase(),
      lowNibble: low.toString(16).toUpperCase(),
      highNibble: high.toString(16).toUpperCase(),
      digits: pair,
    });
  }

  return {
    decoded: prefix + digits.join(''),
    tonLabel,
    npiLabel,
    presentationLabel,
    hasTonNpi,
    skippedOctet3a,
    steps,
  };
}

export function decodeBcdHex(rawHex: string, forceTonNpi?: boolean | null): string {
  return decodeBcdDetailed(rawHex, forceTonNpi).decoded;
}

export function decodePartyNumber(rawValue: string): { number: string; source: string } {
  const val = rawValue.trim();
  if (!val) return { number: '', source: 'none' };

  if (/^\+?[0-9*#]{3,20}$/.test(val)) {
    return { number: val, source: 'tshark' };
  }

  if (
    /^(?:0x)?[0-9a-fA-F:\s-]+$/.test(val) &&
    (val.includes(':') || val.includes(' ') || val.toLowerCase().startsWith('0x') || /[a-fA-F]/.test(val))
  ) {
    const isBinaryIe = val.toLowerCase().startsWith('0x');
    const decoded = decodeBcdHex(val, isBinaryIe ? true : undefined);
    return { number: decoded || val, source: 'bcd-decoder' };
  }

  return { number: val, source: 'raw' };
}

/**
 * 3GPP TS 23.038 GSM 7-bit Default Alphabet septet unpacker.
 * Supports User Data Header (UDH) alignment fill bits and 0x1B extension escapes.
 */
export function unpackGsm7Septets(
  rawHex: string,
  udhiPresent = false,
  udl?: number | null
): { text: string; septets: number[]; fillBits: number } {
  const hex = normalizeHex(rawHex);
  if (!hex || hex.length % 2 !== 0) {
    return { text: '', septets: [], fillBits: 0 };
  }
  const data = hexToBytes(hex);
  if (data.length === 0) {
    return { text: '', septets: [], fillBits: 0 };
  }

  let startBit = 0;
  let udhSeptets = 0;
  let fillBits = 0;

  if (udhiPresent) {
    const udhl = data[0];
    const udhTotalBytes = 1 + udhl;
    if (udhTotalBytes >= data.length) {
      return { text: '', septets: [], fillBits: 0 };
    }
    const udhBits = udhTotalBytes * 8;
    fillBits = (7 - (udhBits % 7)) % 7;
    startBit = udhBits + fillBits;
    udhSeptets = Math.floor(startBit / 7);
  }

  const totalBits = data.length * 8;
  const maxSeptets = Math.max(0, Math.floor((totalBits - startBit) / 7));
  const numSeptets =
    typeof udl === 'number' && udl >= 0
      ? Math.min(maxSeptets, Math.max(0, udl - udhSeptets))
      : maxSeptets;

  const septets: number[] = [];
  for (let i = 0; i < numSeptets; i++) {
    const bitPos = startBit + i * 7;
    const byteIdx = Math.floor(bitPos / 8);
    const bitOffset = bitPos % 8;
    let val = (data[byteIdx] >> bitOffset) & 0x7f;
    if (bitOffset > 1 && byteIdx + 1 < data.length) {
      val |= (data[byteIdx + 1] << (8 - bitOffset)) & 0x7f;
    }
    septets.push(val & 0x7f);
  }

  // Drop trailing TS 23.038 7-bit zero padding '@' when UDL is omitted
  if (
    (udl === null || udl === undefined) &&
    septets.length > 0 &&
    septets[septets.length - 1] === 0x00 &&
    (totalBits - startBit) % 7 === 0 &&
    (data[data.length - 1] & 0xfe) === 0
  ) {
    septets.pop();
  }

  const chars: string[] = [];
  let escaped = false;
  for (const code of septets) {
    if (escaped) {
      chars.push(GSM7_EXT[code] ?? ' ');
      escaped = false;
    } else if (code === 0x1b) {
      escaped = true;
    } else {
      chars.push(GSM7_BASIC[code] ?? '?');
    }
  }

  return { text: chars.join(''), septets, fillBits };
}

export function decodeSmsPayload(
  tsharkText: string,
  rawTpUd: string,
  dcsRaw = '',
  udlRaw = '',
  udhiRaw = ''
): { text: string; decoder: string } {
  if (tsharkText.trim()) {
    return { text: tsharkText.trim(), decoder: 'tshark' };
  }
  if (!rawTpUd.trim()) {
    return { text: '', decoder: 'empty' };
  }

  const dcs = parseIntAuto(dcsRaw);
  const udl = parseIntAuto(udlRaw);
  const udhi = parseIntAuto(udhiRaw) === 1;

  // 3GPP TS 23.038 General Data Coding (bits 7..6 == 00) -> bits 3..2: 00=GSM7, 01=8-bit, 10=UCS2
  if (dcs !== null && (dcs & 0xc0) === 0x00) {
    const alphabet = (dcs >> 2) & 0x03;
    if (alphabet === 0x02) {
      let rawBytes = hexToBytes(rawTpUd);
      // In UCS-2, TP-UDL is the exact number of octets (including UDH); strip trailing LAPDm 0x2B fill bytes
      if (udl !== null && udl > 0 && udl < rawBytes.length) {
        rawBytes = rawBytes.subarray(0, udl);
      }
      let slice = rawBytes;
      if (udhi && rawBytes.length > 0) {
        const udhl = rawBytes[0];
        if (1 + udhl <= rawBytes.length) {
          slice = rawBytes.subarray(1 + udhl);
        }
      }
      let out = '';
      for (let i = 0; i + 1 < slice.length; i += 2) {
        const codeUnit = (slice[i] << 8) | slice[i + 1];
        out += String.fromCharCode(codeUnit);
      }
      return { text: out, decoder: 'ucs2-fallback' };
    }
    if (alphabet === 0x01) {
      return { text: `[8-bit binary: ${normalizeHex(rawTpUd)}]`, decoder: '8bit-raw' };
    }
  }

  const { text } = unpackGsm7Septets(rawTpUd, udhi, udl);
  if (text) {
    return { text, decoder: 'gsm7-fallback' };
  }
  return { text: `[Raw TP-UD: ${rawTpUd}]`, decoder: 'raw' };
}

/**
 * Decode 3GPP TS 24.008 §10.5.1.3 Location Area Identification (5 octets: MCC, MNC, LAC).
 */
export function decodeLai(bytes: Uint8Array): { mcc: string; mnc: string; lac: number } | null {
  if (bytes.length < 5) return null;
  const mcc1 = bytes[0] & 0x0f;
  const mcc2 = (bytes[0] >> 4) & 0x0f;
  const mcc3 = bytes[1] & 0x0f;
  const mnc3 = (bytes[1] >> 4) & 0x0f;
  const mnc1 = bytes[2] & 0x0f;
  const mnc2 = (bytes[2] >> 4) & 0x0f;
  const mcc = `${mcc1}${mcc2}${mcc3}`;
  const mnc = mnc3 === 0x0f ? `${mnc1}${mnc2}` : `${mnc1}${mnc2}${mnc3}`;
  const lac = (bytes[3] << 8) | bytes[4];
  return { mcc, mnc, lac };
}

/**
 * Decode 3GPP TS 24.008 §10.5.1.4 Mobile Identity IE value (IMSI, IMEI, IMEISV, TMSI).
 */
export function decodeMobileIdentity(
  bytes: Uint8Array
): { type: number; value: string } | null {
  if (bytes.length < 1) return null;
  const idType = bytes[0] & 0x07;
  const oddEven = (bytes[0] >> 3) & 0x01;

  if (idType === 4) {
    // TMSI / P-TMSI: byte 0 = 0xF4, followed by 4 octets
    if (bytes.length >= 5) {
      return { type: 4, value: normalizeTmsi(bytesToHex(bytes.subarray(1, 5))) };
    }
    return null;
  }

  if (idType === 1 || idType === 2 || idType === 3) {
    const digits: string[] = [];
    const firstDigit = (bytes[0] >> 4) & 0x0f;
    if (firstDigit <= 9) digits.push(String(firstDigit));
    for (let i = 1; i < bytes.length; i++) {
      const low = bytes[i] & 0x0f;
      const high = (bytes[i] >> 4) & 0x0f;
      if (low <= 9) digits.push(String(low));
      if (high === 0x0f && oddEven === 0 && i === bytes.length - 1) break;
      if (high <= 9) digits.push(String(high));
    }
    return { type: idType, value: digits.join('') };
  }

  return null;
}

/**
 * Pack ASCII/GSM text into 3GPP TS 23.038 GSM 7-bit packed bytes (used by sample PCAP builder).
 */
export function packGsm7Septets(text: string): { bytes: Uint8Array; udl: number } {
  const septets: number[] = [];
  for (const ch of text) {
    const basicIdx = GSM7_BASIC.indexOf(ch);
    if (basicIdx >= 0 && basicIdx !== 0x1b) {
      septets.push(basicIdx);
    } else {
      const extEntry = Object.entries(GSM7_EXT).find(([, v]) => v === ch);
      if (extEntry) {
        septets.push(0x1b, Number(extEntry[0]));
      } else {
        septets.push(0x3f); // '?'
      }
    }
  }
  const totalBits = septets.length * 7;
  const numBytes = Math.ceil(totalBits / 8);
  const out = new Uint8Array(numBytes);
  for (let i = 0; i < septets.length; i++) {
    const bitPos = i * 7;
    const byteIdx = Math.floor(bitPos / 8);
    const bitOffset = bitPos % 8;
    out[byteIdx] |= (septets[i] << bitOffset) & 0xff;
    if (bitOffset > 1 && byteIdx + 1 < numBytes) {
      out[byteIdx + 1] |= (septets[i] >> (8 - bitOffset)) & 0xff;
    }
  }
  return { bytes: out, udl: septets.length };
}

export interface ArfcnFrequencyInfo {
  arfcn: number;
  band: string;
  uplinkMhz: number;
  downlinkMhz: number;
  duplexMhz: number;
  valid: boolean;
}

/**
 * Convert GSM ARFCN to exact Uplink / Downlink RF carrier frequencies (3GPP TS 45.005 §2).
 * Supports P-GSM 900, E-GSM 900, GSM 850, DCS 1800, and PCS 1900 (when pcs1900=true for 512–810).
 */
export function arfcnToFrequency(
  rawArfcn: number | string,
  pcs1900 = false
): ArfcnFrequencyInfo {
  const n = typeof rawArfcn === 'number' ? rawArfcn : Number(String(rawArfcn).trim());
  if (!Number.isInteger(n) || n < 0 || n > 1023) {
    return { arfcn: NaN, band: 'Invalid ARFCN', uplinkMhz: 0, downlinkMhz: 0, duplexMhz: 0, valid: false };
  }

  // P-GSM 900 (1..124)
  if (n >= 1 && n <= 124) {
    const ul = Number((890.0 + 0.2 * n).toFixed(1));
    const dl = Number((ul + 45.0).toFixed(1));
    return { arfcn: n, band: 'P-GSM 900', uplinkMhz: ul, downlinkMhz: dl, duplexMhz: 45.0, valid: true };
  }

  // E-GSM 900 (0, 975..1023)
  if (n === 0 || (n >= 975 && n <= 1023)) {
    const ul = n === 0 ? 890.0 : Number((890.0 + 0.2 * (n - 1024)).toFixed(1));
    const dl = Number((ul + 45.0).toFixed(1));
    return { arfcn: n, band: 'E-GSM 900', uplinkMhz: ul, downlinkMhz: dl, duplexMhz: 45.0, valid: true };
  }

  // GSM 850 (128..251)
  if (n >= 128 && n <= 251) {
    const ul = Number((824.2 + 0.2 * (n - 128)).toFixed(1));
    const dl = Number((ul + 45.0).toFixed(1));
    return { arfcn: n, band: 'GSM 850', uplinkMhz: ul, downlinkMhz: dl, duplexMhz: 45.0, valid: true };
  }

  // PCS 1900 (512..810) or DCS 1800 (512..885)
  if (n >= 512 && n <= 885) {
    if (pcs1900 && n <= 810) {
      const ul = Number((1850.2 + 0.2 * (n - 512)).toFixed(1));
      const dl = Number((ul + 80.0).toFixed(1));
      return { arfcn: n, band: 'PCS 1900', uplinkMhz: ul, downlinkMhz: dl, duplexMhz: 80.0, valid: true };
    }
    const ul = Number((1710.2 + 0.2 * (n - 512)).toFixed(1));
    const dl = Number((ul + 95.0).toFixed(1));
    return { arfcn: n, band: 'DCS 1800', uplinkMhz: ul, downlinkMhz: dl, duplexMhz: 95.0, valid: true };
  }

  // R-GSM 900 (955..974)
  if (n >= 955 && n <= 974) {
    const ul = Number((890.0 + 0.2 * (n - 1024)).toFixed(1));
    const dl = Number((ul + 45.0).toFixed(1));
    return { arfcn: n, band: 'R-GSM 900', uplinkMhz: ul, downlinkMhz: dl, duplexMhz: 45.0, valid: true };
  }

  return { arfcn: n, band: 'Unallocated / Reserved', uplinkMhz: 0, downlinkMhz: 0, duplexMhz: 0, valid: false };
}

export interface TimingAdvanceRange {
  ta: number;
  minMeters: number;
  maxMeters: number;
  midpointMeters: number;
  roundTripUs: number;
  label: string;
}

/**
 * Convert GSM Timing Advance (0–63 bit periods, 1 TA = 3.692 µs ≈ 553.85 m) to subscriber-to-BTS range.
 */
export function timingAdvanceToMeters(rawTa: number): TimingAdvanceRange {
  const ta = Math.max(0, Math.min(63, Math.round(rawTa)));
  const minMeters = Math.round(ta * 553.85);
  const maxMeters = Math.round((ta + 1) * 553.85);
  const midpointMeters = Math.round((minMeters + maxMeters) / 2);
  const roundTripUs = Number((ta * 3.692).toFixed(2));
  const fmt = (m: number) => (m >= 1000 ? `${(m / 1000).toFixed(2)} km` : `${m} m`);
  return {
    ta,
    minMeters,
    maxMeters,
    midpointMeters,
    roundTripUs,
    label: `${fmt(minMeters)} – ${fmt(maxMeters)}`,
  };
}

