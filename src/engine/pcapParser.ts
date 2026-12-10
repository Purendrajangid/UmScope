import {
  A5_ALGORITHMS,
  bytesToHex,
  CC_CAUSE_CODES,
  CC_MSG_TYPES,
  decodeBcdDetailed,
  decodeBcdHex,
  decodeLai,
  decodeMobileIdentity,
  decodeSmsPayload,
  formatUtcTimestamp,
  MM_MSG_TYPES,
  normalizeTmsi,
  parseIntAuto,
  unpackGsm7Septets,
} from './decoders';
import { runForensicsAnalysis } from './forensicsEngine';
import type { DissectedRow, ForensicsReport, PacketDetailRecord, PacketProtocolLayer } from './types';

function readUint16(dv: DataView, off: number, le: boolean): number {
  return dv.getUint16(off, le);
}

function readUint32(dv: DataView, off: number, le: boolean): number {
  return dv.getUint32(off, le);
}

interface RawPacket {
  frameNumber: number;
  epochSec: number;
  linkType: number;
  data: Uint8Array;
}

/**
 * Stream binary PCAP (classic libpcap) or PCAPNG frames without allocating
 * a massive intermediate RawPacket[] array (critical for 250k+ packet captures).
 */
function streamBinaryCapture(
  buffer: ArrayBuffer,
  onPacket: (pkt: RawPacket) => void
): { format: 'PCAP' | 'PCAPNG'; totalPackets: number } {
  const dv = new DataView(buffer);
  const bytes = new Uint8Array(buffer);
  if (bytes.length < 24) {
    throw new Error('File is too small to be a valid PCAP or PCAPNG capture.');
  }

  const magicBE = dv.getUint32(0, false);

  if (magicBE === 0x0a0d0d0a) {
    const totalPackets = streamPcapNg(dv, bytes, onPacket);
    return { format: 'PCAPNG', totalPackets };
  }

  let le = false;
  let nano = false;
  if (magicBE === 0xa1b2c3d4) {
    le = false;
    nano = false;
  } else if (magicBE === 0xd4c3b2a1) {
    le = true;
    nano = false;
  } else if (magicBE === 0xa1b23c4d) {
    le = false;
    nano = true;
  } else if (magicBE === 0x4d3cb2a1) {
    le = true;
    nano = true;
  } else {
    throw new Error(
      `Unsupported binary capture header (0x${magicBE.toString(16).padStart(8, '0')}). Expected PCAP, PCAPNG, or tshark TSV.`
    );
  }

  const linkType = readUint32(dv, 20, le);
  let offset = 24;
  let frameNumber = 0;

  while (offset + 16 <= bytes.length) {
    const tsSec = readUint32(dv, offset, le);
    const tsSub = readUint32(dv, offset + 4, le);
    const inclLen = readUint32(dv, offset + 8, le);
    offset += 16;

    if (inclLen > bytes.length - offset) break;
    frameNumber += 1;
    const epochSec = tsSec + tsSub / (nano ? 1e9 : 1e6);
    onPacket({
      frameNumber,
      epochSec,
      linkType,
      data: bytes.subarray(offset, offset + inclLen),
    });
    offset += inclLen;
  }

  return { format: 'PCAP', totalPackets: frameNumber };
}

function streamPcapNg(
  dv: DataView,
  bytes: Uint8Array,
  onPacket: (pkt: RawPacket) => void
): number {
  const interfaceLinkTypes: number[] = [];
  const interfaceTsResol: number[] = [];
  let le = true;
  let offset = 0;
  let frameNumber = 0;

  while (offset + 12 <= bytes.length) {
    const rawType = dv.getUint32(offset, le);
    const blockType = offset === 0 ? 0x0a0d0d0a : rawType;

    if (blockType === 0x0a0d0d0a) {
      const bomLE = dv.getUint32(offset + 8, true);
      le = bomLE === 0x1a2b3c4d;
    }

    const blockLen = readUint32(dv, offset + 4, le);
    if (blockLen < 12 || offset + blockLen > bytes.length) break;

    if (blockType === 0x00000001 && blockLen >= 20) {
      const linkType = readUint16(dv, offset + 8, le);
      let resol = 1e6;
      // Parse IDB options for if_tsresol (option code 9)
      let optOff = offset + 16;
      const optEnd = offset + blockLen - 4;
      while (optOff + 4 <= optEnd) {
        const optCode = readUint16(dv, optOff, le);
        const optLen = readUint16(dv, optOff + 2, le);
        optOff += 4;
        if (optCode === 0) break;
        if (optCode === 9 && optLen >= 1 && optOff < optEnd) {
          const v = bytes[optOff];
          if ((v & 0x80) === 0) {
            resol = Math.pow(10, v);
          } else {
            resol = Math.pow(2, v & 0x7f);
          }
        }
        const padded = (optLen + 3) & ~3;
        optOff += padded;
      }
      interfaceLinkTypes.push(linkType);
      interfaceTsResol.push(resol);
    } else if (blockType === 0x00000006 && blockLen >= 32) {
      const ifaceId = readUint32(dv, offset + 8, le);
      const tsHigh = readUint32(dv, offset + 12, le);
      const tsLow = readUint32(dv, offset + 16, le);
      const capLen = readUint32(dv, offset + 20, le);
      const dataStart = offset + 28;
      if (dataStart + capLen <= offset + blockLen) {
        frameNumber += 1;
        const ts64 = tsHigh * 4294967296 + tsLow;
        const resol = interfaceTsResol[ifaceId] ?? 1e6;
        onPacket({
          frameNumber,
          epochSec: ts64 / resol,
          linkType: interfaceLinkTypes[ifaceId] ?? 1,
          data: bytes.subarray(dataStart, dataStart + capLen),
        });
      }
    } else if (blockType === 0x00000003 && blockLen >= 16) {
      const dataStart = offset + 12;
      const capLen = blockLen - 16;
      frameNumber += 1;
      onPacket({
        frameNumber,
        epochSec: 0,
        linkType: interfaceLinkTypes[0] ?? 1,
        data: bytes.subarray(dataStart, dataStart + capLen),
      });
    }

    offset += blockLen;
  }

  return frameNumber;
}

interface TransportInfo {
  linkTypeLabel: string;
  encapsulation: string;
  srcIp?: string;
  dstIp?: string;
  srcPort?: number;
  dstPort?: number;
  gsmtapOffset: number;
  gsmtap: Uint8Array;
}

const LINK_TYPE_LABELS: Record<number, string> = {
  0: 'BSD Loopback (DLT 0)',
  1: 'Ethernet (DLT 1)',
  12: 'Raw IP (DLT 12)',
  101: 'Raw IP (DLT 101)',
  108: 'OpenBSD Loop (DLT 108)',
  113: 'Linux Cooked SLL (DLT 113)',
  147: 'User DLT / Raw GSMTAP (DLT 147)',
  276: 'Linux Cooked SLL2 (DLT 276)',
};

const GSMTAP_SUBTYPES: Record<number, string> = {
  0x01: 'BCCH',
  0x02: 'CCCH',
  0x03: 'RACH',
  0x04: 'AGCH',
  0x05: 'PCH',
  0x07: 'SDCCH',
  0x08: 'SDCCH/8',
  0x09: 'TCH/F',
  0x0a: 'TCH/H',
  0x0b: 'PACCH',
  0x0c: 'CBCH52',
  0x0d: 'PDCH',
  0x10: 'VOICE_F (TCH/F Speech)',
  0x11: 'VOICE_H (TCH/H Speech)',
  0x87: 'SACCH / SDCCH',
  0x88: 'SACCH/8',
  0x89: 'SACCH / TCH/F',
  0x8a: 'SACCH / TCH/H',
};

const AMR_MODE_RATES: Record<number, { rate: string; bytes: number }> = {
  0: { rate: '4.75 kbps', bytes: 12 },
  1: { rate: '5.15 kbps', bytes: 13 },
  2: { rate: '5.90 kbps', bytes: 15 },
  3: { rate: '6.70 kbps', bytes: 17 },
  4: { rate: '7.40 kbps', bytes: 19 },
  5: { rate: '7.95 kbps', bytes: 20 },
  6: { rate: '10.2 kbps', bytes: 26 },
  7: { rate: '12.2 kbps', bytes: 31 },
  8: { rate: 'SID (Comfort Noise)', bytes: 5 },
  15: { rate: 'NO_DATA', bytes: 0 },
};

const RR_CHANNEL_MODES: Record<number, string> = {
  0x00: 'Signalling only',
  0x01: 'Speech Full Rate v1 (GSM-FR)',
  0x21: 'Speech Full Rate v2 (GSM-EFR)',
  0x41: 'Speech Full Rate v3 (AMR-FR)',
  0x05: 'Speech Half Rate v1 (GSM-HR)',
  0x45: 'Speech Half Rate v3 (AMR-HR)',
  0x0f: 'Data 9.6 kbps',
  0x0b: 'Data 4.8 kbps',
};

function isLikelyFacchLapdm(body: Uint8Array): boolean {
  if (body.length < 5) return false;
  // Standard GSM-FR (33B) and GSM-EFR (31B) voice frames are never 23-byte LAPDm FACCH
  if (body.length === 33 && (body[0] & 0xf0) === 0xd0) return false;
  if (body.length === 31 && (body[0] & 0xf0) === 0xc0) return false;
  if (body.length === 14 || body.length === 15) return false;

  const addr = body[0];
  const ctrl = body[1];
  const lenOctet = body[2];
  // Valid LAPDm address on FACCH: EA=1, LPD=00, SAPI=0 or 3 (0x01, 0x03, 0x0d, 0x0f)
  const validAddr = addr === 0x01 || addr === 0x03 || addr === 0x0d || addr === 0x0f;
  const el = lenOctet & 0x01;
  const l3Len = (lenOctet >> 2) & 0x3f;
  if (!validAddr || el !== 1) return false;

  if (body.length === 23) {
    if (l3Len > 20) return false;
    // Check 0x2B fill padding after payload if L < 20
    if (l3Len < 20 && body[3 + l3Len] !== 0x2b) return false;
    if ((ctrl & 0x03) === 0x01 && l3Len === 0) return true; // S-frame RR/RNR/REJ
    if ((ctrl & 0x03) === 0x03) return true; // U-frame SABM/UA/DISC/DM/UI
    if ((ctrl & 0x01) === 0 && l3Len >= 2) {
      const pd = body[3] & 0x0f;
      return pd === 0x03 || pd === 0x05 || pd === 0x06 || pd === 0x09;
    }
    return false;
  }

  // Synthetic long FACCH frame (> 23 bytes)
  if (body.length > 23 && l3Len >= 2) {
    const pd = body[3] & 0x0f;
    return pd === 0x03 || pd === 0x05 || pd === 0x06 || pd === 0x09;
  }
  return false;
}

function classifyVoicePayload(
  body: Uint8Array,
  subType: number
): { codec: string; isEncrypted: boolean; isExportableGsmFr: boolean } {
  // GSM 06.10 Full Rate (FR): 33 bytes, magic high nibble 0xD
  if (body.length === 33 && (body[0] & 0xf0) === 0xd0) {
    return { codec: 'GSM-FR (TS 06.10 · 13 kbps)', isEncrypted: false, isExportableGsmFr: true };
  }
  // GSM 06.60 Enhanced Full Rate (EFR): 31 bytes, magic high nibble 0xC
  if (body.length === 31 && (body[0] & 0xf0) === 0xc0) {
    return { codec: 'GSM-EFR (TS 06.60 · 12.2 kbps)', isEncrypted: false, isExportableGsmFr: false };
  }
  // GSM 06.20 Half Rate (HR): 14 bytes raw or 15 bytes with RFC 5993 TOC
  if ((body.length === 14 || body.length === 15) && (subType === 0x0a || subType === 0x11)) {
    return { codec: 'GSM-HR (TS 06.20 · 5.6 kbps)', isEncrypted: false, isExportableGsmFr: false };
  }
  // AMR-NB (RFC 4867 / Osmocom ToC or CMR+ToC)
  if (body.length >= 2 && body.length <= 34) {
    const ft0 = (body[0] >> 3) & 0x0f;
    const m0 = AMR_MODE_RATES[ft0];
    if (m0 && (body[0] & 0x83) === 0 && body.length === 1 + m0.bytes) {
      return { codec: `AMR-NB (TS 26.101 · ${m0.rate})`, isEncrypted: false, isExportableGsmFr: false };
    }
    const ft1 = (body[1] >> 3) & 0x0f;
    const m1 = AMR_MODE_RATES[ft1];
    if (m1 && (body[1] & 0x83) === 0 && body.length === 2 + m1.bytes) {
      return { codec: `AMR-NB (TS 26.101 · ${m1.rate})`, isEncrypted: false, isExportableGsmFr: false };
    }
  }
  if (subType === 0x10 || subType === 0x11) {
    return {
      codec: subType === 0x10 ? 'GSM Full-Rate Voice (Raw)' : 'GSM Half-Rate Voice (Raw)',
      isEncrypted: false,
      isExportableGsmFr: false,
    };
  }
  return {
    codec: subType === 0x0a ? 'Raw / Encrypted TCH/H Traffic' : 'Raw / Encrypted TCH/F Traffic',
    isEncrypted: true,
    isExportableGsmFr: false,
  };
}

function formatIpv4(data: Uint8Array, off: number): string {
  return `${data[off]}.${data[off + 1]}.${data[off + 2]}.${data[off + 3]}`;
}

function extractGsmtapWithMeta(data: Uint8Array, linkType: number): TransportInfo | null {
  if (data.length < 16) return null;
  const linkTypeLabel = LINK_TYPE_LABELS[linkType] ?? `DLT ${linkType}`;

  if (data[0] === 0x02 && data[1] >= 0x04 && data[2] === 0x01) {
    return {
      linkTypeLabel,
      encapsulation: 'Raw GSMTAP',
      gsmtapOffset: 0,
      gsmtap: data,
    };
  }

  let ipOffset = -1;
  let etherType = 0;

  if (linkType === 1) {
    if (data.length < 14) return null;
    etherType = (data[12] << 8) | data[13];
    ipOffset = 14;
    if (etherType === 0x8100 && data.length >= 18) {
      etherType = (data[16] << 8) | data[17];
      ipOffset = 18;
    }
  } else if (linkType === 113) {
    if (data.length < 16) return null;
    etherType = (data[14] << 8) | data[15];
    ipOffset = 16;
  } else if (linkType === 276) {
    if (data.length < 20) return null;
    etherType = (data[0] << 8) | data[1];
    ipOffset = 20;
  } else if (linkType === 0 || linkType === 108) {
    if (data.length < 4) return null;
    ipOffset = 4;
    etherType = (data[4] >> 4) === 6 ? 0x86dd : 0x0800;
  } else if (linkType === 101 || linkType === 12) {
    ipOffset = 0;
    etherType = (data[0] >> 4) === 6 ? 0x86dd : 0x0800;
  } else {
    return null;
  }

  if (ipOffset < 0 || ipOffset >= data.length) return null;

  let udpOffset = -1;
  let srcIp: string | undefined;
  let dstIp: string | undefined;
  let ipVer = 'IPv4';

  if (etherType === 0x0800 && ipOffset + 20 <= data.length) {
    const ihl = (data[ipOffset] & 0x0f) * 4;
    const proto = data[ipOffset + 9];
    if (proto !== 17) return null;
    srcIp = formatIpv4(data, ipOffset + 12);
    dstIp = formatIpv4(data, ipOffset + 16);
    udpOffset = ipOffset + ihl;
  } else if (etherType === 0x86dd && ipOffset + 40 <= data.length) {
    const nextHdr = data[ipOffset + 6];
    if (nextHdr !== 17) return null;
    ipVer = 'IPv6';
    udpOffset = ipOffset + 40;
  } else {
    return null;
  }

  if (udpOffset < 0 || udpOffset + 8 > data.length) return null;
  const srcPort = (data[udpOffset] << 8) | data[udpOffset + 1];
  const dstPort = (data[udpOffset + 2] << 8) | data[udpOffset + 3];
  const gsmtapOffset = udpOffset + 8;
  const payload = data.subarray(gsmtapOffset);

  if (payload.length < 16) return null;
  if (
    ((dstPort === 4729 || srcPort === 4729) && payload[0] === 0x02 && payload[1] >= 0x04) ||
    (payload[0] === 0x02 && payload[1] === 0x04 && payload[2] === 0x01)
  ) {
    return {
      linkTypeLabel,
      encapsulation: `${linkTypeLabel} -> ${ipVer} -> UDP -> GSMTAP`,
      srcIp,
      dstIp,
      srcPort,
      dstPort,
      gsmtapOffset,
      gsmtap: payload,
    };
  }
  return null;
}

function decodeSmsScts(bytes: Uint8Array): string {
  if (bytes.length < 7) return '';
  const semi = (b: number) => `${b & 0x0f}${(b >> 4) & 0x0f}`;
  const yy = semi(bytes[0]);
  const mm = semi(bytes[1]);
  const dd = semi(bytes[2]);
  const hh = semi(bytes[3]);
  const mi = semi(bytes[4]);
  const ss = semi(bytes[5]);
  // Timezone octet: bit 3 of low nibble is sign (1 = negative), remaining digits = quarter hours
  const tzByte = bytes[6];
  const neg = (tzByte & 0x08) !== 0;
  const tzTens = tzByte & 0x07;
  const tzOnes = (tzByte >> 4) & 0x0f;
  const quarters = tzTens * 10 + tzOnes;
  const tzH = Math.floor((quarters * 15) / 60);
  const tzM = (quarters * 15) % 60;
  const tzStr = `UTC${neg ? '-' : '+'}${String(tzH).padStart(2, '0')}:${String(tzM).padStart(2, '0')}`;
  return `20${yy}-${mm}-${dd} ${hh}:${mi}:${ss} ${tzStr}`;
}

/**
 * Decode 3GPP TS 23.040 TP-OA / TP-DA address (supports numeric BCD AND 7-bit Alphanumeric Sender IDs!).
 */
function decodeSmsAddress(bytes: Uint8Array, offset: number): { addr: string; nextOffset: number } {
  if (offset + 2 > bytes.length) return { addr: '', nextOffset: bytes.length };
  const semiOctetLen = bytes[offset];
  const tonNpi = bytes[offset + 1];
  const ton = (tonNpi >> 4) & 0x07;
  const byteLen = Math.ceil(semiOctetLen / 2);
  const start = offset + 2;
  const end = Math.min(bytes.length, start + byteLen);

  // TON == 5 (0b101) -> Alphanumeric Sender ID encoded in GSM 7-bit default alphabet
  if (ton === 5) {
    const alphaHex = bytesToHex(bytes.subarray(start, end));
    const numChars = Math.floor((semiOctetLen * 4) / 7);
    const { text } = unpackGsm7Septets(alphaHex, false, numChars);
    return { addr: text || alphaHex, nextOffset: end };
  }

  const addrBytes = new Uint8Array(1 + (end - start));
  addrBytes[0] = tonNpi;
  addrBytes.set(bytes.subarray(start, end), 1);
  return {
    addr: decodeBcdHex(bytesToHex(addrBytes), true),
    nextOffset: end,
  };
}

function parseUdhConcat(ud: Uint8Array): { ref: number; total: number; part: number } | undefined {
  if (ud.length < 6) return undefined;
  const udhl = ud[0];
  let pos = 1;
  const end = Math.min(ud.length, 1 + udhl);
  while (pos + 2 <= end) {
    const iei = ud[pos];
    const iel = ud[pos + 1];
    if (pos + 2 + iel > end) break;
    if (iei === 0x00 && iel === 3) {
      // 8-bit concat reference
      return { ref: ud[pos + 2], total: ud[pos + 3], part: ud[pos + 4] };
    }
    if (iei === 0x08 && iel === 4) {
      // 16-bit concat reference
      return {
        ref: (ud[pos + 2] << 8) | ud[pos + 3],
        total: ud[pos + 4],
        part: ud[pos + 5],
      };
    }
    pos += 2 + iel;
  }
  return undefined;
}

function dissectSmsTpdu(tpdu: Uint8Array, isDeliver: boolean, row: DissectedRow): void {
  if (tpdu.length < 4) return;
  const firstOctet = tpdu[0];
  const udhi = (firstOctet >> 6) & 0x01;
  const vpf = (firstOctet >> 3) & 0x03;
  row.smsTpFirstOctet = firstOctet;
  row.smsUdhi = String(udhi);
  row.smsDirection = isDeliver ? 'MT' : 'MO';

  let pos = 1;
  if (!isDeliver) {
    pos += 1; // TP-MR
    const da = decodeSmsAddress(tpdu, pos);
    row.smsDa = da.addr;
    pos = da.nextOffset;
  } else {
    const oa = decodeSmsAddress(tpdu, pos);
    row.smsOa = oa.addr;
    pos = oa.nextOffset;
  }

  if (pos + 2 > tpdu.length) return;
  const pid = tpdu[pos++];
  const dcs = tpdu[pos++];
  row.smsPid = `0x${pid.toString(16).padStart(2, '0')}`;
  row.smsDcs = `0x${dcs.toString(16).padStart(2, '0')}`;

  if (isDeliver) {
    if (pos + 7 > tpdu.length) return;
    row.smsScts = decodeSmsScts(tpdu.subarray(pos, pos + 7));
    pos += 7;
  } else {
    if (vpf === 2) pos += 1;
    else if (vpf === 1 || vpf === 3) pos += 7;
  }

  if (pos >= tpdu.length) return;
  const udl = tpdu[pos++];
  row.smsUdl = String(udl);
  const ud = tpdu.subarray(pos);
  if (ud.length > 0) {
    row.smsTpUd = bytesToHex(ud);
    if (udhi === 1) {
      row.smsUdhConcat = parseUdhConcat(ud);
    }
  }
}

function decodeArfcnBitmap0(bytes16: Uint8Array): number[] {
  if (bytes16.length < 16) return [];
  const format = (bytes16[0] >> 6) & 0x03;
  // Bit map 0 format (3GPP TS 44.018 §10.5.2.1b): P-GSM ARFCNs 1..124
  if (format === 0) {
    const arfcns: number[] = [];
    for (let b = 3; b >= 0; b--) {
      if ((bytes16[0] >> b) & 1) arfcns.push(121 + b);
    }
    for (let byteIdx = 1; byteIdx < 16; byteIdx++) {
      for (let bit = 7; bit >= 0; bit--) {
        if ((bytes16[byteIdx] >> bit) & 1) {
          arfcns.push((15 - byteIdx) * 8 + bit + 1);
        }
      }
    }
    return arfcns.sort((a, b) => a - b);
  }
  return [];
}

function decodeSiRestOctetsCro(rest: Uint8Array | undefined): number | undefined {
  if (!rest || rest.length < 2) return undefined;
  // 3GPP TS 44.018 §10.5.2.34: bit 7 is L/H against 0x2B (bit 7 of 0x2B is 0 -> 1 means H = Selection Parameters present)
  if ((rest[0] & 0x80) !== 0) {
    const croRaw = rest[0] & 0x3f;
    return croRaw * 2; // 2 dB steps (0..126 dB)
  }
  return undefined;
}

function hasStatic2bFillPadding(tail: Uint8Array): boolean {
  let run = 0;
  for (let i = 0; i < tail.length; i++) {
    if (tail[i] === 0x2b) {
      run += 1;
      if (run >= 4) return true;
    } else {
      run = 0;
    }
  }
  return false;
}

function dissectGsmLayer3(l3: Uint8Array, row: DissectedRow, restOctets?: Uint8Array): boolean {
  if (l3.length < 2) return false;
  const pd = l3[0] & 0x0f;
  const rawMt = l3[1];

  // Radio Resource (RR, PD = 0x06)
  if (pd === 0x06) {
    const mt = rawMt;
    row.rrTypes.push(mt);
    row.protocolLayer = mt >= 0x19 && mt <= 0x1e ? 'BCCH' : 'RR';

    if (mt === 0x35 && l3.length >= 3) {
      const cms = l3[2] & 0x0f;
      const sc = cms & 0x01;
      const algId = (cms >> 1) & 0x07;
      row.rrSc.push(sc);
      row.rrAlgId.push(algId);
      row.messageLabel = sc === 0 ? 'Cipher Mode Command (A5/0)' : `Cipher Mode Command (A5/${algId + 1})`;
      return true;
    }
    // System Information Type 1 (0x19): Cell Channel Description (Cell Allocation ARFCNs)
    if (mt === 0x19 && l3.length >= 18) {
      const arfcns = decodeArfcnBitmap0(l3.subarray(2, 18));
      row.sysInfo = { siType: 'SI1', arfcns };
      row.messageLabel = `System Info Type 1 (${arfcns.length} CA ARFCNs)`;
      return true;
    }
    // System Information Type 2 (0x1A): Neighbor Cell Description
    if (mt === 0x1a && l3.length >= 18) {
      const arfcns = decodeArfcnBitmap0(l3.subarray(2, 18));
      row.sysInfo = { siType: 'SI2', arfcns };
      row.messageLabel = `System Info Type 2 (${arfcns.length} Neighbor ARFCNs)`;
      return true;
    }
    // System Information Type 3 (0x1B): CI, LAI, Control Channel Desc (ATT, T3212), Cell Options, SI3 Rest Octets (CRO)
    if (mt === 0x1b && l3.length >= 9) {
      const ci = (l3[2] << 8) | l3[3];
      const lai = decodeLai(l3.subarray(4, 9));
      row.cellIds.push(String(ci));
      if (lai) {
        row.mccs.push(lai.mcc);
        row.mncs.push(lai.mnc);
        row.lacs.push(String(lai.lac));
      }
      let attAllowed: boolean | undefined;
      let t3212Minutes: number | undefined;
      let radioLinkTimeout: number | undefined;
      let dtxMode: string | undefined;
      if (l3.length >= 12) {
        attAllowed = ((l3[9] >> 6) & 0x01) === 1;
        t3212Minutes = l3[11] * 6;
      }
      if (l3.length >= 13) {
        radioLinkTimeout = ((l3[12] & 0x0f) + 1) * 4;
        const dtxIdx = (l3[12] >> 4) & 0x03;
        dtxMode = ['MS may use DTX', 'MS shall use DTX', 'MS shall not use DTX', 'Reserved'][dtxIdx];
      }
      const restSlice = restOctets && restOctets.length >= 2 ? restOctets : l3.length >= 20 ? l3.subarray(18) : undefined;
      const croDb = decodeSiRestOctetsCro(restSlice);
      row.sysInfo = {
        siType: 'SI3',
        t3212Minutes,
        croDb,
        attAllowed,
        dtxMode,
        radioLinkTimeout,
      };
      row.messageLabel = `System Info Type 3 (CI ${ci}${t3212Minutes !== undefined ? ` · T3212 ${t3212Minutes}m` : ''}${croDb !== undefined ? ` · CRO +${croDb}dB` : ''})`;
      return true;
    }
    // System Information Type 4 (0x1C): LAI + SI4 Rest Octets (CRO)
    if (mt === 0x1c && l3.length >= 7) {
      const lai = decodeLai(l3.subarray(2, 7));
      if (lai) {
        row.mccs.push(lai.mcc);
        row.mncs.push(lai.mnc);
        row.lacs.push(String(lai.lac));
      }
      const croDb = decodeSiRestOctetsCro(restOctets);
      row.sysInfo = { siType: 'SI4', croDb };
      row.messageLabel = `System Info Type 4${croDb !== undefined ? ` (CRO +${croDb}dB)` : ''}`;
      return true;
    }
    // System Information Type 5 (0x1D, SACCH): Neighbor Cell Description
    if (mt === 0x1d && l3.length >= 18) {
      const arfcns = decodeArfcnBitmap0(l3.subarray(2, 18));
      row.sysInfo = { siType: 'SI5', arfcns };
      row.messageLabel = `System Info Type 5 (${arfcns.length} Neighbor ARFCNs)`;
      return true;
    }
    // System Information Type 6 (0x1E, SACCH): CI, LAI, Cell Options
    if (mt === 0x1e && l3.length >= 10) {
      const ci = (l3[2] << 8) | l3[3];
      const lai = decodeLai(l3.subarray(4, 9));
      row.cellIds.push(String(ci));
      if (lai) {
        row.mccs.push(lai.mcc);
        row.mncs.push(lai.mnc);
        row.lacs.push(String(lai.lac));
      }
      const radioLinkTimeout = ((l3[9] & 0x0f) + 1) * 4;
      row.sysInfo = { siType: 'SI6', radioLinkTimeout };
      row.messageLabel = `System Info Type 6 (CI ${ci})`;
      return true;
    }
    // RR Measurement Report (0x15, SACCH Uplink, 3GPP TS 44.018 §9.1.21)
    if (mt === 0x15 && l3.length >= 6) {
      const baUsed = ((l3[2] >> 7) & 0x01) === 1;
      const dtxUsed = ((l3[2] >> 6) & 0x01) === 1;
      const rxlevFull = -110 + (l3[2] & 0x3f);
      const rxlevSub = -110 + (l3[3] & 0x3f);
      const rxqualFull = (l3[4] >> 4) & 0x07;
      const rxqualSub = (l3[4] >> 1) & 0x07;
      const rawNcell = ((l3[4] & 0x01) << 2) | ((l3[5] >> 6) & 0x03);
      const neighborCount = rawNcell === 7 ? 0 : rawNcell;
      row.rfMeasurement = {
        rxlevFull,
        rxlevSub,
        rxqualFull,
        rxqualSub,
        dtxUsed,
        baUsed,
        neighborCount,
      };
      row.messageLabel = `RR Measurement Report (${rxlevFull} dBm · RxQual ${rxqualFull})`;
      return true;
    }
    if (mt === 0x27 && l3.length >= 6) {
      // RR Paging Response (0x27): byte 2 = CKSN/spare, byte 3 = Classmark2 len, then Mobile Identity LV
      const cm2Len = l3[3];
      const miOff = 4 + cm2Len;
      if (miOff < l3.length) {
        const miLen = l3[miOff];
        if (miOff + 1 + miLen <= l3.length) {
          const mi = decodeMobileIdentity(l3.subarray(miOff + 1, miOff + 1 + miLen));
          if (mi) {
            row.idTypes.push(mi.type);
            if (mi.type === 1) row.imsis.push(mi.value);
            else if (mi.type === 4) row.tmsis.push(mi.value);
          }
        }
      }
      row.messageLabel = 'RR Paging Response';
      return true;
    }
    if (mt === 0x2e && l3.length >= 6) {
      // RR Assignment Command (3GPP TS 44.018 §9.1.2):
      // Bytes 2..4 = Channel Description 2, Byte 5 = Power Command, optional IEs from byte 6
      const chDesc0 = l3[2];
      const chDesc1 = l3[3];
      const chDesc2 = l3[4];
      const chTypeBits = (chDesc0 >> 3) & 0x1f;
      const targetTimeslot = chDesc0 & 0x07;
      let targetChannelType = `Channel 0x${chTypeBits.toString(16)}`;
      if (chTypeBits === 0x01) targetChannelType = 'TCH/F + ACCHs';
      else if ((chTypeBits & 0x1e) === 0x02) targetChannelType = 'TCH/H + ACCHs';
      else if ((chTypeBits & 0x1c) === 0x04) targetChannelType = 'SDCCH/4 + SACCH';
      else if ((chTypeBits & 0x18) === 0x08) targetChannelType = 'SDCCH/8 + SACCH';

      const hopping = ((chDesc1 >> 4) & 0x01) === 1;
      const targetArfcn = hopping ? undefined : ((chDesc1 & 0x03) << 8) | chDesc2;
      const maio = hopping ? ((chDesc1 & 0x0f) << 2) | ((chDesc2 >> 6) & 0x03) : undefined;
      const hsn = hopping ? chDesc2 & 0x3f : undefined;

      // Scan optional IEs for Channel Mode (IEI 0x63, Type 3 TV = 2 bytes)
      let speechMode = 'Unspecified (Default Speech/Signalling)';
      let pos = 6;
      while (pos < l3.length) {
        const iei = l3[pos];
        if ((iei & 0x80) !== 0) {
          pos += 1; // Type 1 TV
          continue;
        }
        if (iei === 0x63 && pos + 1 < l3.length) {
          const modeVal = l3[pos + 1];
          speechMode = RR_CHANNEL_MODES[modeVal] ?? `Mode 0x${modeVal.toString(16).padStart(2, '0')}`;
          pos += 2;
          continue;
        }
        if (iei === 0x64 || iei === 0x66 || iei === 0x62 || iei === 0x1c) {
          // Fixed-length Type 3 TVs (Channel Description 4B, Cell Channel Desc 17B, etc.)
          if (iei === 0x64 || iei === 0x1c) pos += 4;
          else if (iei === 0x62) pos += 17;
          else pos += 2;
          continue;
        }
        if (pos + 1 < l3.length) {
          const len = l3[pos + 1];
          pos += 2 + len;
        } else {
          break;
        }
      }

      row.tchAssignment = {
        targetTimeslot,
        targetChannelType,
        hopping,
        targetArfcn,
        maio,
        hsn,
        speechMode,
      };
      row.messageLabel = `RR Assignment Command (${targetChannelType} · TS ${targetTimeslot})`;
      return true;
    }

    // RR Paging Request Type 1 (0x21), Type 2 (0x22), Type 3 (0x24) — 3GPP TS 44.018 §9.1.22–24
    if ((mt === 0x21 || mt === 0x22 || mt === 0x24) && l3.length >= 4) {
      const chNeededNames = ['Any Channel', 'SDCCH', 'TCH/F (Full Rate)', 'TCH/H or TCH/F'];
      const chNeed1 = chNeededNames[(l3[2] >> 4) & 0x03];
      const chNeed2 = chNeededNames[(l3[2] >> 6) & 0x03];
      const entries: NonNullable<DissectedRow['pagingEntries']> = [];

      const pushMi = (miBytes: Uint8Array, pagingType: 'Type 1' | 'Type 2' | 'Type 3', chNeed: string) => {
        const mi = decodeMobileIdentity(miBytes);
        if (!mi) return;
        if (mi.type === 1 && mi.value.length >= 6) {
          entries.push({ pagingType, identityType: 'IMSI', identity: mi.value, channelNeeded: chNeed });
          row.imsis.push(mi.value);
        } else if (mi.type === 4) {
          entries.push({ pagingType, identityType: 'TMSI', identity: mi.value, channelNeeded: chNeed });
          row.tmsis.push(mi.value);
        }
      };

      const pushFixedTmsi = (slice: Uint8Array, pagingType: 'Type 2' | 'Type 3', chNeed: string) => {
        if (slice.length < 4) return;
        const hex = bytesToHex(slice).toLowerCase();
        if (hex === 'ffffffff' || hex === '00000000') return;
        const tmsi = `0x${hex}`;
        entries.push({ pagingType, identityType: 'TMSI', identity: tmsi, channelNeeded: chNeed });
        row.tmsis.push(tmsi);
      };

      if (mt === 0x21) {
        // Type 1: MI 1 LV at byte 3, optional MI 2 TLV (IEI 0x17) after MI 1
        const mi1Len = l3[3];
        if (mi1Len > 0 && 4 + mi1Len <= l3.length) {
          pushMi(l3.subarray(4, 4 + mi1Len), 'Type 1', chNeed1);
        }
        const mi2Off = 4 + mi1Len;
        if (mi2Off + 2 <= l3.length && l3[mi2Off] === 0x17) {
          const mi2Len = l3[mi2Off + 1];
          if (mi2Len > 0 && mi2Off + 2 + mi2Len <= l3.length) {
            pushMi(l3.subarray(mi2Off + 2, mi2Off + 2 + mi2Len), 'Type 1', chNeed2);
          }
        }
      } else if (mt === 0x22) {
        // Type 2: two 4-byte fixed TMSIs + optional MI 3 TLV (IEI 0x17)
        if (l3.length >= 7) pushFixedTmsi(l3.subarray(3, 7), 'Type 2', chNeed1);
        if (l3.length >= 11) pushFixedTmsi(l3.subarray(7, 11), 'Type 2', chNeed2);
        if (l3.length >= 13 && l3[11] === 0x17) {
          const mi3Len = l3[12];
          if (mi3Len > 0 && 13 + mi3Len <= l3.length) {
            pushMi(l3.subarray(13, 13 + mi3Len), 'Type 2', chNeed1);
          }
        }
      } else if (mt === 0x24) {
        // Type 3: up to four 4-byte fixed TMSIs
        for (let i = 0; i < 4; i++) {
          const off = 3 + i * 4;
          if (off + 4 <= l3.length) {
            pushFixedTmsi(l3.subarray(off, off + 4), 'Type 3', i % 2 === 0 ? chNeed1 : chNeed2);
          }
        }
      }

      if (entries.length === 0) return false; // Skip idle/empty dummy paging bursts
      row.pagingEntries = entries;
      const typeTag = mt === 0x21 ? 'Type 1' : mt === 0x22 ? 'Type 2' : 'Type 3';
      const hasImsi = entries.some((e) => e.identityType === 'IMSI');
      row.messageLabel = `RR Paging Request ${typeTag} (${hasImsi ? 'IMSI' : 'TMSI'} · ${entries.length})`;
      return true;
    }

    // RR Immediate Assignment (0x3F) — 3GPP TS 44.018 §9.1.18 (Channel Grant + Timing Advance)
    if (mt === 0x3f && l3.length >= 10) {
      const isGprsTbf = ((l3[2] >> 4) & 0x01) === 1;
      const chDesc0 = l3[3];
      const chDesc1 = l3[4];
      const chDesc2 = l3[5];
      const chTypeBits = (chDesc0 >> 3) & 0x1f;
      const timeslot = chDesc0 & 0x07;
      let channelType = isGprsTbf ? 'PDCH (GPRS TBF)' : `Channel 0x${chTypeBits.toString(16)}`;
      if (!isGprsTbf) {
        if (chTypeBits === 0x01) channelType = 'TCH/F + ACCHs';
        else if ((chTypeBits & 0x1e) === 0x02) channelType = 'TCH/H + ACCHs';
        else if ((chTypeBits & 0x1c) === 0x04) channelType = 'SDCCH/4 + SACCH';
        else if ((chTypeBits & 0x18) === 0x08) channelType = 'SDCCH/8 + SACCH';
      }
      const hopping = ((chDesc1 >> 4) & 0x01) === 1;
      const targetArfcn = hopping ? undefined : ((chDesc1 & 0x03) << 8) | chDesc2;
      const maio = hopping ? ((chDesc1 & 0x0f) << 2) | ((chDesc2 >> 6) & 0x03) : undefined;
      const hsn = hopping ? chDesc2 & 0x3f : undefined;
      const requestReference = l3[6];
      const timingAdvance = l3[9] & 0x3f;

      row.immAssignment = {
        isGprsTbf,
        channelType,
        timeslot,
        hopping,
        targetArfcn,
        maio,
        hsn,
        timingAdvance,
        requestReference,
      };
      row.messageLabel = `RR Immediate Assignment (${channelType} · TS ${timeslot} · TA ${timingAdvance})`;
      return true;
    }

    row.messageLabel = `RR Message 0x${mt.toString(16)}`;
    return true;
  }

  // Mobility Management (MM, PD = 0x05)
  if (pd === 0x05) {
    const mt = rawMt & 0x3f;
    row.mmTypes.push(mt);
    row.protocolLayer = 'MM';
    row.messageLabel = MM_MSG_TYPES[mt] ?? `MM Message 0x${mt.toString(16)}`;

    if (mt === 0x08 && l3.length >= 10) {
      const lai = decodeLai(l3.subarray(3, 8));
      if (lai) {
        row.mccs.push(lai.mcc);
        row.mncs.push(lai.mnc);
        row.lacs.push(String(lai.lac));
      }
      const miLen = l3[9];
      if (10 + miLen <= l3.length) {
        const mi = decodeMobileIdentity(l3.subarray(10, 10 + miLen));
        if (mi) {
          row.idTypes.push(mi.type);
          if (mi.type === 1) row.imsis.push(mi.value);
          else if (mi.type === 2) row.imeis.push(mi.value);
          else if (mi.type === 3) row.imeisvs.push(mi.value);
          else if (mi.type === 4) row.tmsis.push(mi.value);
        }
      }
      return true;
    }

    if (mt === 0x02 && l3.length >= 7) {
      const lai = decodeLai(l3.subarray(2, 7));
      if (lai) {
        row.mccs.push(lai.mcc);
        row.mncs.push(lai.mnc);
        row.lacs.push(String(lai.lac));
      }
      if (l3.length >= 9 && l3[7] === 0x17) {
        const miLen = l3[8];
        if (9 + miLen <= l3.length) {
          const mi = decodeMobileIdentity(l3.subarray(9, 9 + miLen));
          if (mi) {
            row.idTypes.push(mi.type);
            if (mi.type === 1) row.imsis.push(mi.value);
            else if (mi.type === 4) row.tmsis.push(mi.value);
          }
        }
      }
      return true;
    }

    if (mt === 0x1a && l3.length >= 9) {
      const lai = decodeLai(l3.subarray(2, 7));
      if (lai) {
        row.mccs.push(lai.mcc);
        row.mncs.push(lai.mnc);
        row.lacs.push(String(lai.lac));
      }
      const miLen = l3[7];
      if (8 + miLen <= l3.length) {
        const mi = decodeMobileIdentity(l3.subarray(8, 8 + miLen));
        if (mi) {
          row.idTypes.push(mi.type);
          if (mi.type === 4) row.tmsis.push(mi.value);
          else if (mi.type === 1) row.imsis.push(mi.value);
        }
      }
      return true;
    }

    if (mt === 0x18 && l3.length >= 3) {
      row.idTypes.push(l3[2] & 0x07);
      return true;
    }

    if (mt === 0x19 && l3.length >= 4) {
      const miLen = l3[2];
      if (3 + miLen <= l3.length) {
        const mi = decodeMobileIdentity(l3.subarray(3, 3 + miLen));
        if (mi) {
          row.idTypes.push(mi.type);
          if (mi.type === 1) row.imsis.push(mi.value);
          else if (mi.type === 2) row.imeis.push(mi.value);
          else if (mi.type === 3) row.imeisvs.push(mi.value);
          else if (mi.type === 4) row.tmsis.push(mi.value);
        }
      }
      return true;
    }

    if (mt === 0x12 && l3.length >= 19) {
      row.rands.push(bytesToHex(l3.subarray(3, 19)));
      return true;
    }

    if (mt === 0x14 && l3.length >= 6) {
      row.sress.push(bytesToHex(l3.subarray(2, 6)));
      return true;
    }

    if (mt === 0x24 && l3.length >= 6) {
      // CM Service Request (0x24): byte 2 = Service Type/CKSN, byte 3 = Classmark2 len, then Mobile Identity LV
      const cm2Len = l3[3];
      const miOff = 4 + cm2Len;
      if (miOff < l3.length) {
        const miLen = l3[miOff];
        if (miOff + 1 + miLen <= l3.length) {
          const mi = decodeMobileIdentity(l3.subarray(miOff + 1, miOff + 1 + miLen));
          if (mi) {
            row.idTypes.push(mi.type);
            if (mi.type === 1) row.imsis.push(mi.value);
            else if (mi.type === 4) row.tmsis.push(mi.value);
          }
        }
      }
      return true;
    }

    return true;
  }

  // Call Control (CC, PD = 0x03)
  if (pd === 0x03) {
    const ti = (l3[0] >> 4) & 0x07;
    const mt = rawMt & 0x3f;
    row.protocolLayer = 'CC';
    row.ccTi = ti;
    row.ccTypes.push(mt);
    row.messageLabel = `CC ${CC_MSG_TYPES[mt] ?? `0x${mt.toString(16)}`}`;

    if (mt === 0x05 || mt === 0x07) {
      // Setup (0x05) or Connect (0x07): scan TLV IEs for Calling (0x5C), Called (0x5E), Connected (0x4C)
      let pos = 2;
      while (pos < l3.length) {
        const iei = l3[pos];
        if ((iei & 0x80) !== 0) {
          pos += 1;
          continue;
        }
        if (iei === 0x34) {
          pos += 2;
          continue;
        }
        if (pos + 2 > l3.length) break;
        const len = l3[pos + 1];
        const valStart = pos + 2;
        const valEnd = Math.min(l3.length, valStart + len);
        if (iei === 0x5c) {
          row.clgPartyBcd.push(`0x${bytesToHex(l3.subarray(valStart, valEnd))}`);
        } else if (iei === 0x5e) {
          row.cldPartyBcd.push(`0x${bytesToHex(l3.subarray(valStart, valEnd))}`);
        } else if (iei === 0x4c) {
          row.connectedPartyBcd.push(`0x${bytesToHex(l3.subarray(valStart, valEnd))}`);
        }
        pos = valEnd;
      }
      return true;
    }

    if (mt === 0x25 && l3.length >= 4) {
      // Disconnect (0x25): Mandatory Cause LV at byte 2 (len, coding/location, cause value)
      const causeLen = l3[2];
      if (causeLen >= 2 && 3 + causeLen <= l3.length) {
        row.ccCause = l3[4] & 0x7f;
      }
      return true;
    }

    return true;
  }

  // SMS (PD = 0x09, 3GPP TS 24.011) — mask N(SD) bit 6 on uplink CP-DATA (0x01 / 0x41)
  if (pd === 0x09 && (rawMt & 0x3f) === 0x01 && l3.length >= 6) {
    row.protocolLayer = 'SMS';
    const cpLen = l3[2];
    const rp = l3.subarray(3, Math.min(l3.length, 3 + cpLen));
    if (rp.length >= 6) {
      const rpType = rp[0] & 0x07; // 0 = MO (MS->Net), 1 = MT (Net->MS)
      row.smsRpMr = rp[1];
      row.messageLabel = rpType === 1 ? 'SMS-DELIVER (MT)' : 'SMS-SUBMIT (MO)';
      if (rpType === 0 || rpType === 1) {
        let p = 2; // skip RP-MTI & RP-MR
        // RP-Originator Address (SMSC on MT)
        if (p < rp.length) {
          const oaLen = rp[p++];
          if (oaLen > 0 && p + oaLen <= rp.length) {
            row.smsSmsc = decodeBcdHex(bytesToHex(rp.subarray(p, p + oaLen)), true);
          }
          p += oaLen;
        }
        // RP-Destination Address (SMSC on MO)
        if (p < rp.length) {
          const daLen = rp[p++];
          if (daLen > 0 && p + daLen <= rp.length && !row.smsSmsc) {
            row.smsSmsc = decodeBcdHex(bytesToHex(rp.subarray(p, p + daLen)), true);
          }
          p += daLen;
        }
        if (p < rp.length) {
          const rpUdLen = rp[p++];
          const tpdu = rp.subarray(p, Math.min(rp.length, p + rpUdLen));
          dissectSmsTpdu(tpdu, rpType === 1, row);
          return true;
        }
      }
    }
  }

  // Supplementary Services / USSD (PD = 0x0B, 3GPP TS 24.080)
  if (pd === 0x0b && l3.length >= 4) {
    const mt = rawMt & 0x3f;
    const ssMsgNames: Record<number, string> = {
      0x3b: 'Register',
      0x3a: 'Facility',
      0x2a: 'Release Complete',
    };
    const msgName = ssMsgNames[mt] ?? `SS 0x${mt.toString(16).padStart(2, '0')}`;
    row.protocolLayer = 'OTHER';

    // Locate Facility IE (IEI = 0x1C) TLV in Layer 3 payload
    let facBytes: Uint8Array | null = null;
    let pos = 2;
    while (pos + 2 <= l3.length) {
      const iei = l3[pos];
      if ((iei & 0x80) !== 0) {
        pos += 1;
        continue;
      }
      const len = l3[pos + 1];
      if (pos + 2 + len > l3.length) break;
      if (iei === 0x1c) {
        facBytes = l3.subarray(pos + 2, pos + 2 + len);
        break;
      }
      pos += 2 + len;
    }

    if (facBytes && facBytes.length >= 4) {
      // Lightweight ASN.1 BER scanner for USSD Operation Code (0x02) + DCS (0x04 len 1) + USSD String (0x04 len N)
      const opNames: Record<number, string> = {
        59: 'processUnstructuredSS-Request',
        60: 'unstructuredSS-Request',
        61: 'unstructuredSS-Notify',
        10: 'registerSS',
        11: 'eraseSS',
        12: 'activateSS',
        13: 'deactivateSS',
        14: 'interrogateSS',
      };
      let operation = 'Supplementary Service Facility';
      let dcsByte = 0x0f;
      let ussdStrBytes: Uint8Array | null = null;
      const octetStrings: Uint8Array[] = [];

      const scanBer = (buf: Uint8Array) => {
        let p = 0;
        let seenInvokeId = false;
        while (p + 2 <= buf.length) {
          const tag = buf[p++];
          let len = buf[p++];
          if (len === 0x81 && p < buf.length) {
            len = buf[p++];
          } else if (len === 0x82 && p + 1 < buf.length) {
            len = (buf[p] << 8) | buf[p + 1];
            p += 2;
          }
          if (len < 0 || p + len > buf.length) break;
          const val = buf.subarray(p, p + len);
          p += len;

          const isConstructed = (tag & 0x20) !== 0;
          if (isConstructed) {
            scanBer(val);
          } else if (tag === 0x02 && val.length === 1) {
            if (!seenInvokeId) {
              seenInvokeId = true;
            } else if (opNames[val[0]]) {
              operation = opNames[val[0]];
            }
          } else if (tag === 0x04) {
            octetStrings.push(val);
          }
        }
      };

      scanBer(facBytes);
      if (octetStrings.length >= 2 && octetStrings[0].length === 1) {
        dcsByte = octetStrings[0][0];
        ussdStrBytes = octetStrings[1];
      } else if (octetStrings.length === 1 && octetStrings[0].length > 1) {
        ussdStrBytes = octetStrings[0];
      }

      const rawHex = ussdStrBytes ? bytesToHex(ussdStrBytes) : bytesToHex(facBytes);
      let decodedText = '';
      if (ussdStrBytes && ussdStrBytes.length > 0) {
        if ((dcsByte & 0x0c) === 0x08 || dcsByte === 0x48) {
          // UCS-2 UTF-16BE
          const chars: string[] = [];
          for (let i = 0; i + 1 < ussdStrBytes.length; i += 2) {
            chars.push(String.fromCharCode((ussdStrBytes[i] << 8) | ussdStrBytes[i + 1]));
          }
          decodedText = chars.join('');
        } else {
          decodedText = unpackGsm7Septets(bytesToHex(ussdStrBytes), false, null).text;
        }
      }

      row.ussd = {
        messageType: msgName,
        operation,
        dcs: `0x${dcsByte.toString(16).padStart(2, '0')}`,
        text: decodedText,
        rawHex: rawHex.toUpperCase(),
        direction: row.uplink ? 'MS -> Network' : 'Network -> MS',
      };
      row.messageLabel = `USSD ${msgName}${decodedText ? ` (${decodedText.slice(0, 24)})` : ''}`;
      return true;
    }

    row.messageLabel = `SS ${msgName}`;
    return true;
  }

  // GPRS Mobility Management (GMM, PD = 0x08, 3GPP TS 24.008)
  if (pd === 0x08) {
    const gmmNames: Record<number, string> = {
      0x01: 'Attach Request',
      0x02: 'Attach Accept',
      0x03: 'Attach Complete',
      0x04: 'Attach Reject',
      0x05: 'Detach Request',
      0x06: 'Detach Accept',
      0x08: 'Routing Area Update Request',
      0x09: 'Routing Area Update Accept',
      0x0a: 'Routing Area Update Complete',
      0x0b: 'Routing Area Update Reject',
      0x0c: 'Service Request',
      0x0d: 'Service Accept',
      0x0e: 'Service Reject',
      0x10: 'P-TMSI Reallocation Command',
      0x12: 'Authentication & Ciphering Request',
      0x13: 'Authentication & Ciphering Response',
      0x15: 'Identity Request',
      0x16: 'Identity Response',
    };
    const msgType = gmmNames[rawMt] ?? `GMM 0x${rawMt.toString(16).padStart(2, '0')}`;
    let identity: string | undefined;
    let rai: string | undefined;

    if (rawMt === 0x16 && l3.length >= 4) {
      const miLen = l3[2];
      if (3 + miLen <= l3.length) {
        const mi = decodeMobileIdentity(l3.subarray(3, 3 + miLen));
        if (mi) {
          identity = mi.value;
          if (mi.type === 1) row.imsis.push(mi.value);
          else if (mi.type === 2) row.imeis.push(mi.value);
          else if (mi.type === 4) row.tmsis.push(mi.value);
        }
      }
    } else if (rawMt === 0x01 && l3.length >= 8) {
      // Attach Request: byte 2 = MS Network Cap len -> skip -> Attach type/CKSN (1B) -> DRX (2B) -> Mobile Identity LV -> Old RAI (6B)
      const capLen = l3[2];
      const miOff = 3 + capLen + 3;
      if (miOff < l3.length) {
        const miLen = l3[miOff];
        if (miOff + 1 + miLen <= l3.length) {
          const mi = decodeMobileIdentity(l3.subarray(miOff + 1, miOff + 1 + miLen));
          if (mi) {
            identity = mi.value;
            if (mi.type === 1) row.imsis.push(mi.value);
            else if (mi.type === 4) row.tmsis.push(mi.value);
          }
          const raiOff = miOff + 1 + miLen;
          if (raiOff + 6 <= l3.length) {
            const lai = decodeLai(l3.subarray(raiOff, raiOff + 5));
            const rac = l3[raiOff + 5];
            if (lai) {
              rai = `${lai.mcc}-${lai.mnc} · LAC ${lai.lac} · RAC ${rac}`;
            }
          }
        }
      }
    } else if (rawMt === 0x08 && l3.length >= 9) {
      // RAU Request: byte 2 = Update type/CKSN, bytes 3..8 = Old RAI (6B)
      const lai = decodeLai(l3.subarray(3, 8));
      const rac = l3[8];
      if (lai) {
        rai = `${lai.mcc}-${lai.mnc} · LAC ${lai.lac} · RAC ${rac}`;
      }
    }

    row.protocolLayer = 'MM';
    row.gmmEvent = { protocol: 'GMM', messageType: msgType, identity, rai };
    row.messageLabel = `GPRS GMM ${msgType}`;
    return true;
  }

  // GPRS Session Management (SM, PD = 0x0A, 3GPP TS 24.008)
  if (pd === 0x0a) {
    const smNames: Record<number, string> = {
      0x41: 'Activate PDP Context Request',
      0x42: 'Activate PDP Context Accept',
      0x43: 'Activate PDP Context Reject',
      0x46: 'Deactivate PDP Context Request',
      0x47: 'Deactivate PDP Context Accept',
    };
    const msgType = smNames[rawMt] ?? `SM 0x${rawMt.toString(16).padStart(2, '0')}`;
    row.protocolLayer = 'OTHER';
    row.gmmEvent = { protocol: 'SM', messageType: msgType };
    row.messageLabel = `GPRS SM ${msgType}`;
    return true;
  }

  return false;
}

function buildL3Layers(row: DissectedRow, l3: Uint8Array): PacketProtocolLayer[] {
  const outLayers: PacketProtocolLayer[] = [];

  // Special Wireshark-style 3-tier dissection for GSM SMS (CP-DATA -> RP-DATA -> GSM SMS TPDU)
  if (row.protocolLayer === 'SMS' && (row.smsOa || row.smsDa || row.smsTpUd || row.smsText)) {
    const isMt = row.smsDirection !== 'MO';
    outLayers.push({
      name: 'GSM A-I/F DTAP — CP-DATA',
      summary: `Protocol Discriminator: SMS (0x09) · CP-User-Data (${l3.length > 2 ? l3[2] : l3.length} bytes)`,
      fields: [
        { name: 'Protocol Discriminator', value: 'SMS messages (0x09)', hex: l3.length > 0 ? l3[0].toString(16).padStart(2, '0').toUpperCase() : undefined },
        { name: 'DTAP SMS Message Type', value: 'CP-DATA (0x01)', hex: l3.length > 1 ? l3[1].toString(16).padStart(2, '0').toUpperCase() : undefined },
        { name: 'CP-User-Data Length', value: l3.length > 2 ? `${l3[2]} bytes` : '-' },
      ],
    });

    outLayers.push({
      name: `GSM A-I/F RP — RP-DATA (${isMt ? 'Network to MS' : 'MS to Network'})`,
      summary: `RP-MR ${row.smsRpMr ?? '-'} · SMSC ${row.smsSmsc || 'None'}`,
      fields: [
        { name: 'Message Type', value: isMt ? 'RP-DATA (Network to MS) (0x01)' : 'RP-DATA (MS to Network) (0x00)' },
        { name: 'RP-Message Reference', value: row.smsRpMr !== undefined ? String(row.smsRpMr) : '-' },
        { name: isMt ? 'RP-Originator Address (SMSC)' : 'RP-Destination Address (SMSC)', value: row.smsSmsc || '(empty)' },
      ],
    });

    const tpFields: PacketProtocolLayer['fields'] = [];
    if (row.smsTpFirstOctet !== undefined) {
      const fo = row.smsTpFirstOctet;
      const tpRp = (fo >> 7) & 1;
      const tpUdhi = (fo >> 6) & 1;
      const tpSri = (fo >> 5) & 1;
      const tpMms = (fo >> 2) & 1;
      const tpMti = fo & 0x03;
      tpFields.push({
        name: 'TP-MTI (Message Type Indicator)',
        value: tpMti === 0 ? 'SMS-DELIVER (0)' : tpMti === 1 ? 'SMS-SUBMIT (1)' : `Type ${tpMti}`,
        hex: fo.toString(16).padStart(2, '0').toUpperCase(),
      });
      tpFields.push({
        name: 'TPDU Flags',
        value: `TP-RP=${tpRp} · TP-UDHI=${tpUdhi} (${tpUdhi ? 'UDH present' : 'Short message only'}) · TP-SRI=${tpSri} · TP-MMS=${tpMms}`,
      });
    }
    if (row.smsOa) tpFields.push({ name: 'TP-Originating-Address (TP-OA)', value: row.smsOa });
    if (row.smsDa) tpFields.push({ name: 'TP-Destination-Address (TP-DA)', value: row.smsDa });
    if (row.smsPid) {
      tpFields.push({
        name: 'TP-PID (Protocol Identifier)',
        value: row.smsPid === '0x40' ? '0x40 (Short Message Type 0 — Silent SMS)' : row.smsPid,
      });
    }
    if (row.smsDcs) tpFields.push({ name: 'TP-DCS (Data Coding Scheme)', value: row.smsDcs });
    if (row.smsScts) tpFields.push({ name: 'TP-Service-Centre-Time-Stamp', value: row.smsScts });
    if (row.smsUdl) tpFields.push({ name: 'TP-User-Data-Length (TP-UDL)', value: row.smsUdl });
    if (row.smsUdhConcat) {
      tpFields.push({
        name: 'UDH Concatenation Header',
        value: `Part ${row.smsUdhConcat.part}/${row.smsUdhConcat.total} (Ref 0x${row.smsUdhConcat.ref.toString(16).toUpperCase()})`,
      });
    }
    const decoded = decodeSmsPayload(
      row.smsText ?? '',
      row.smsTpUd ?? '',
      row.smsDcs ?? '',
      row.smsUdl ?? '',
      row.smsUdhi ?? ''
    );
    tpFields.push({
      name: 'TP-User-Data (SMS text)',
      value: decoded.text || '(empty)',
      hex: row.smsTpUd ? row.smsTpUd.toUpperCase() : undefined,
    });

    outLayers.push({
      name: `GSM SMS TPDU (GSM 03.40) ${isMt ? 'SMS-DELIVER' : 'SMS-SUBMIT'}`,
      summary: `${row.smsOa || row.smsDa || '-'} · ${decoded.text.slice(0, 64)}`,
      fields: tpFields,
    });
    return outLayers;
  }

  const fields: PacketProtocolLayer['fields'] = [];
  if (l3.length >= 2) {
    const pd = l3[0] & 0x0f;
    const pdNames: Record<number, string> = {
      0x03: 'Call Control; call related SS messages (3)',
      0x05: 'Mobility Management (5)',
      0x06: 'Radio Resource Management (6)',
      0x08: 'GPRS Mobility Management (8)',
      0x09: 'SMS CP-DATA (9)',
      0x0a: 'GPRS Session Management (10)',
      0x0b: 'Non-Call Related Supplementary Services / USSD (11)',
    };
    fields.push({
      name: 'Protocol Discriminator',
      value: pdNames[pd] ?? `0x${pd.toString(16)}`,
      hex: l3[0].toString(16).padStart(2, '0').toUpperCase(),
    });
    fields.push({
      name: 'Message Type',
      value: row.messageLabel ?? `0x${l3[1].toString(16).padStart(2, '0')}`,
      hex: l3[1].toString(16).padStart(2, '0').toUpperCase(),
    });
  }

  if (row.ccTi !== undefined) {
    fields.push({ name: 'Transaction Identifier (TI)', value: String(row.ccTi) });
  }
  if (row.clgPartyBcd.length > 0) {
    const detail = decodeBcdDetailed(row.clgPartyBcd[0]);
    fields.push({
      name: 'Calling Party BCD Number (0x5C)',
      value: `${detail.decoded || row.clgPartyBcd[0]} — ${detail.tonLabel} · ${detail.npiLabel}${detail.skippedOctet3a ? ` · ${detail.presentationLabel}` : ''}`,
      hex: row.clgPartyBcd[0].replace(/^0x/i, '').toUpperCase(),
    });
  }
  if (row.cldPartyBcd.length > 0) {
    const detail = decodeBcdDetailed(row.cldPartyBcd[0]);
    fields.push({
      name: 'Called Party BCD Number (0x5E)',
      value: `${detail.decoded || row.cldPartyBcd[0]} — ${detail.tonLabel} · ${detail.npiLabel}`,
      hex: row.cldPartyBcd[0].replace(/^0x/i, '').toUpperCase(),
    });
  }
  if (row.connectedPartyBcd.length > 0) {
    const detail = decodeBcdDetailed(row.connectedPartyBcd[0]);
    fields.push({
      name: 'Connected Number (0x4C)',
      value: `${detail.decoded || row.connectedPartyBcd[0]} — ${detail.tonLabel}`,
      hex: row.connectedPartyBcd[0].replace(/^0x/i, '').toUpperCase(),
    });
  }
  if (row.ccCause !== undefined) {
    fields.push({
      name: 'CC Disconnect Cause',
      value: `${row.ccCause} (${CC_CAUSE_CODES[row.ccCause] ?? 'Unspecified'})`,
    });
  }
  if (row.rrSc.length > 0) {
    const sc = row.rrSc[0];
    const algId = row.rrAlgId[0] ?? 0;
    const algLabel = sc === 0 ? 'A5/0 (No Ciphering / Cleartext)' : A5_ALGORITHMS[algId] ?? `A5/${algId + 1}`;
    fields.push({ name: 'Start Ciphering (SC)', value: sc === 0 ? '0 (Start Ciphering OFF)' : '1 (Start Ciphering ON)' });
    fields.push({ name: 'Ciphering Algorithm', value: algLabel });
  }
  if (row.imsis.length > 0) fields.push({ name: 'IMSI (E.212)', value: row.imsis.join(', ') });
  if (row.imeis.length > 0) fields.push({ name: 'IMEI', value: row.imeis.join(', ') });
  if (row.imeisvs.length > 0) fields.push({ name: 'IMEISV', value: row.imeisvs.join(', ') });
  if (row.tmsis.length > 0) fields.push({ name: 'TMSI', value: row.tmsis.join(', ') });
  if (row.rands.length > 0) fields.push({ name: 'Authentication Challenge (RAND)', value: row.rands.join(', ') });
  if (row.sress.length > 0) fields.push({ name: 'Authentication Response (SRES)', value: row.sress.join(', ') });
  if (row.mccs.length > 0 || row.lacs.length > 0 || row.cellIds.length > 0) {
    fields.push({
      name: 'Cell Global Identity (LAI / CI)',
      value: `MCC ${row.mccs[0] ?? '-'} · MNC ${row.mncs[0] ?? '-'} · LAC ${row.lacs[0] ?? '-'} · CI ${row.cellIds[0] ?? '-'}`,
    });
  }
  if (row.tchAssignment) {
    const ta = row.tchAssignment;
    fields.push({
      name: 'Assigned Traffic Channel',
      value: `${ta.targetChannelType} · Timeslot ${ta.targetTimeslot}`,
    });
    fields.push({
      name: 'RF Allocation',
      value: ta.hopping
        ? `Frequency Hopping (MAIO ${ta.maio ?? '-'}, HSN ${ta.hsn ?? '-'})`
        : `Non-Hopping ARFCN ${ta.targetArfcn ?? '-'}`,
    });
    fields.push({
      name: 'Channel / Speech Mode (0x63)',
      value: ta.speechMode,
    });
  }
  if (row.pagingEntries && row.pagingEntries.length > 0) {
    row.pagingEntries.forEach((pe, idx) => {
      fields.push({
        name: `Paged Subscriber #${idx + 1} (${pe.pagingType})`,
        value: `${pe.identityType}: ${pe.identity} · Channel Needed: ${pe.channelNeeded}`,
      });
    });
  }
  if (row.immAssignment) {
    const ia = row.immAssignment;
    fields.push({
      name: 'Granted Channel',
      value: `${ia.channelType} · Timeslot ${ia.timeslot}`,
    });
    fields.push({
      name: 'RF Allocation',
      value: ia.hopping
        ? `Frequency Hopping (MAIO ${ia.maio ?? '-'}, HSN ${ia.hsn ?? '-'})`
        : `Non-Hopping ARFCN ${ia.targetArfcn ?? '-'}`,
    });
    fields.push({
      name: 'Timing Advance (TA)',
      value: `TA ${ia.timingAdvance} (~${Math.round(ia.timingAdvance * 553.85)} – ${Math.round((ia.timingAdvance + 1) * 553.85)} m from BTS)`,
    });
    fields.push({
      name: 'RACH Request Reference',
      value: `0x${ia.requestReference.toString(16).padStart(2, '0').toUpperCase()}`,
    });
  }
  if (row.ussd) {
    const u = row.ussd;
    fields.push({ name: 'SS Operation', value: u.operation });
    fields.push({ name: 'USSD Direction', value: u.direction });
    fields.push({ name: 'USSD Data Coding Scheme', value: u.dcs });
    fields.push({ name: 'Decoded USSD String', value: u.text || '(empty)', hex: u.rawHex });
  }
  if (row.sysInfo) {
    const si = row.sysInfo;
    fields.push({ name: 'System Information Type', value: si.siType });
    if (si.t3212Minutes !== undefined) {
      fields.push({ name: 'T3212 Periodic Location Update Timer', value: si.t3212Minutes === 0 ? 'Disabled (0 min)' : `${si.t3212Minutes} minutes` });
    }
    if (si.croDb !== undefined) {
      fields.push({ name: 'Cell Reselect Offset (CRO)', value: `+${si.croDb} dB` });
    }
    if (si.attAllowed !== undefined) {
      fields.push({ name: 'IMSI Attach/Detach (ATT)', value: si.attAllowed ? 'Allowed (1)' : 'Not Allowed (0)' });
    }
    if (si.radioLinkTimeout !== undefined) {
      fields.push({ name: 'Radio Link Timeout', value: `${si.radioLinkTimeout} SACCH blocks` });
    }
    if (si.dtxMode) {
      fields.push({ name: 'DTX Mode', value: si.dtxMode });
    }
    if (si.arfcns && si.arfcns.length > 0) {
      fields.push({ name: si.siType === 'SI1' ? 'Cell Allocation ARFCNs' : 'Neighbor Cell ARFCNs', value: si.arfcns.join(', ') });
    }
  }
  if (row.rfMeasurement) {
    const rf = row.rfMeasurement;
    fields.push({ name: 'Serving Cell RxLev (Full / Sub)', value: `${rf.rxlevFull} dBm / ${rf.rxlevSub} dBm` });
    fields.push({ name: 'Serving Cell RxQual (Full / Sub)', value: `${rf.rxqualFull} / ${rf.rxqualSub} (0 = best, 7 = worst BER)` });
    fields.push({ name: 'DTX / BA-USED', value: `DTX=${rf.dtxUsed ? 'Used' : 'Not Used'} · BA=${rf.baUsed ? '1' : '0'}` });
    fields.push({ name: 'Reported Neighbor Cells', value: String(rf.neighborCount) });
  }
  if (row.gmmEvent) {
    const g = row.gmmEvent;
    fields.push({ name: 'GPRS Protocol', value: g.protocol === 'GMM' ? 'GPRS Mobility Management (GMM)' : 'GPRS Session Management (SM)' });
    fields.push({ name: 'GPRS Message', value: g.messageType });
    if (g.identity) fields.push({ name: 'Mobile Identity', value: g.identity });
    if (g.rai) fields.push({ name: 'Routing Area Identity (RAI)', value: g.rai });
  }
  if (row.staticFillFrame) {
    fields.push({
      name: 'L2 Fill-Frame Audit (3GPP TS 44.006 §5.2)',
      value: 'Static 0x2B trailing padding octets detected (non-randomized L2 fill)',
    });
  }
  if (
    row.rrTypes.length > 0 &&
    row.rrSc.length === 0 &&
    row.lacs.length === 0 &&
    !row.tchAssignment &&
    !row.pagingEntries &&
    !row.immAssignment &&
    !row.sysInfo &&
    !row.rfMeasurement
  ) {
    fields.push({ name: 'RR Message Type', value: row.messageLabel ?? `0x${row.rrTypes[0].toString(16)}` });
  }

  outLayers.push({
    name: `GSM A-I/F DTAP / Layer 3 (${row.protocolLayer ?? 'OTHER'})`,
    summary: `${row.messageLabel ?? 'GSM Signaling'} (${l3.length} bytes)`,
    fields,
  });
  return outLayers;
}

interface LapdmBuffer {
  chunks: Uint8Array[];
  totalBytes: number;
  frames: string[];
  lastNs: number;
  lastEpoch: number;
}

interface LastSingleIFrame {
  ns: number;
  epoch: number;
  fingerprint: string;
}

/**
 * 3GPP TS 44.006 LAPDm I-frame segment reassembler across consecutive 23-byte radio bursts.
 * Essential for real GSMTAP captures (e.g. gr-gsm / OsmocomBB) where SMS PDUs and CC Setup
 * messages exceed 20 bytes and span multiple M=1..M=0 LAPDm frames.
 */
class LapdmReassembler {
  private buffers = new Map<string, LapdmBuffer>();
  private lastSingle = new Map<string, LastSingleIFrame>();

  reset(streamKey: string): void {
    this.buffers.delete(streamKey);
  }

  processIFrame(
    streamKey: string,
    ns: number,
    more: boolean,
    seg: Uint8Array,
    frameNum: string,
    epochSec: number
  ): { l3: Uint8Array; segmentFrames: string[] } | null {
    let buf = this.buffers.get(streamKey);

    // Expire stale incomplete reassembly buffers (> 15 seconds gap)
    if (buf && epochSec > 0 && buf.lastEpoch > 0 && epochSec - buf.lastEpoch > 15) {
      this.buffers.delete(streamKey);
      buf = undefined;
    }

    if (buf) {
      // Drop ARQ retransmission of identical N(S)
      if (ns === buf.lastNs) {
        return null;
      }
      // If sequence jumped unexpectedly, discard broken partial buffer
      const expectedNs = (buf.lastNs + 1) & 0x07;
      if (ns !== expectedNs) {
        this.buffers.delete(streamKey);
        buf = undefined;
      }
    }

    if (more) {
      const copy = new Uint8Array(seg);
      if (!buf) {
        this.buffers.set(streamKey, {
          chunks: [copy],
          totalBytes: copy.length,
          frames: [frameNum],
          lastNs: ns,
          lastEpoch: epochSec,
        });
      } else if (buf.chunks.length < 24 && buf.totalBytes + copy.length <= 512) {
        buf.chunks.push(copy);
        buf.totalBytes += copy.length;
        buf.frames.push(frameNum);
        buf.lastNs = ns;
        buf.lastEpoch = epochSec;
      } else {
        this.buffers.delete(streamKey);
      }
      return null;
    }

    // M == 0 (final segment or single unsegmented I-frame)
    if (buf) {
      const merged = new Uint8Array(buf.totalBytes + seg.length);
      let off = 0;
      for (const ch of buf.chunks) {
        merged.set(ch, off);
        off += ch.length;
      }
      merged.set(seg, off);
      const segmentFrames = [...buf.frames, frameNum];
      this.buffers.delete(streamKey);
      return { l3: merged, segmentFrames };
    }

    // Deduplicate retransmitted single-frame I-frame within 2s on same stream
    const fp = `${seg.length}:${seg[0] ?? 0}:${seg[1] ?? 0}:${seg[seg.length - 1] ?? 0}`;
    const prev = this.lastSingle.get(streamKey);
    if (
      prev &&
      prev.ns === ns &&
      prev.fingerprint === fp &&
      epochSec > 0 &&
      prev.epoch > 0 &&
      Math.abs(epochSec - prev.epoch) < 2.0
    ) {
      return null;
    }
    this.lastSingle.set(streamKey, { ns, epoch: epochSec, fingerprint: fp });
    return { l3: seg, segmentFrames: [frameNum] };
  }
}

interface DissectState {
  reassembler: LapdmReassembler;
  seenBcchKeys: Set<string>;
  seenRfMeasDetails: number;
  detailedPacketCount: number;
}

function dissectGsmtapPacket(pkt: RawPacket, state: DissectState): DissectedRow | null {
  const transport = extractGsmtapWithMeta(pkt.data, pkt.linkType);
  if (!transport) return null;
  const gsmtap = transport.gsmtap;
  if (gsmtap.length < 17) return null;

  const hdrLen = gsmtap[1] * 4;
  if (gsmtap[2] !== 0x01 || hdrLen > gsmtap.length) return null;

  const timeslot = gsmtap[3];
  const rawArfcn = (gsmtap[4] << 8) | gsmtap[5];
  const uplink = (rawArfcn & 0x4000) !== 0;
  const arfcn = rawArfcn & 0x3fff;
  const signalDbm = gsmtap[6] > 127 ? gsmtap[6] - 256 : gsmtap[6];
  const snrDb = gsmtap[7] > 127 ? gsmtap[7] - 256 : gsmtap[7];
  const gsmFn =
    ((gsmtap[8] << 24) | (gsmtap[9] << 16) | (gsmtap[10] << 8) | gsmtap[11]) >>> 0;
  const subType = gsmtap[12];
  const subSlot = gsmtap[14];
  const body = gsmtap.subarray(hdrLen);
  if (body.length < 3) return null;

  const row: DissectedRow = {
    frameNumber: String(pkt.frameNumber),
    timeEpoch: pkt.epochSec,
    arfcn: String(arfcn),
    uplink,
    timeslot: String(timeslot),
    subSlot: String(subSlot),
    chanType: String(subType),
    mmTypes: [],
    rrTypes: [],
    ccTypes: [],
    idTypes: [],
    imsis: [],
    imeis: [],
    imeisvs: [],
    tmsis: [],
    clgPartyBcd: [],
    cldPartyBcd: [],
    connectedPartyBcd: [],
    msisdns: [],
    rrSc: [],
    rrAlgId: [],
    rands: [],
    sress: [],
    mccs: [],
    mncs: [],
    lacs: [],
    cellIds: [],
  };

  const isExplicitVoice = subType === 0x10 || subType === 0x11;
  const isTchVoice =
    (subType === 0x09 || subType === 0x0a) && !isLikelyFacchLapdm(body);

  if (isExplicitVoice || isTchVoice) {
    const voiceInfo = classifyVoicePayload(body, subType);
    const chanLabel = `${GSMTAP_SUBTYPES[subType] ?? `SubType 0x${subType.toString(16)}`} (0x${subType.toString(16).padStart(2, '0')})`;
    const payloadHex = bytesToHex(body).toUpperCase();
    row.protocolLayer = 'OTHER';
    row.messageLabel = `Voice Traffic Frame (${voiceInfo.codec})`;
    row.voiceFrame = {
      subType,
      channelType: chanLabel,
      codec: voiceInfo.codec,
      isEncrypted: voiceInfo.isEncrypted,
      isExportableGsmFr: voiceInfo.isExportableGsmFr,
      payloadBytes: body.length,
      payloadHex,
      gsmFn,
      signalDbm,
      snrDb,
    };

    if (state.detailedPacketCount < 4000) {
      state.detailedPacketCount += 1;
      const tsStr = formatUtcTimestamp(pkt.epochSec);
      const channelStr = `ARFCN:${arfcn} / TS:${timeslot} / SS:${subSlot}`;
      const direction: PacketDetailRecord['direction'] = uplink
        ? 'Uplink (MS -> BTS)'
        : 'Downlink (BTS -> MS)';
      row.packetDetail = {
        frameNumber: String(pkt.frameNumber),
        timestamp: tsStr,
        epochSec: pkt.epochSec,
        capturedBytes: pkt.data.length,
        linkTypeLabel: transport.linkTypeLabel,
        direction,
        protocolLayer: 'OTHER',
        messageLabel: row.messageLabel,
        channel: channelStr,
        rawFrameHex: bytesToHex(pkt.data).toUpperCase(),
        gsmtapHex: bytesToHex(gsmtap).toUpperCase(),
        l3Hex: payloadHex,
        layers: [
          {
            name: 'Frame & Link Layer',
            summary: `Frame #${pkt.frameNumber} · ${pkt.data.length} bytes on wire · ${transport.linkTypeLabel}`,
            fields: [
              { name: 'Frame Number', value: `#${pkt.frameNumber}` },
              { name: 'Arrival Time (UTC)', value: tsStr },
              { name: 'Captured Length', value: `${pkt.data.length} bytes` },
              { name: 'Encapsulation', value: transport.encapsulation },
              ...(transport.srcIp && transport.dstIp
                ? [
                    {
                      name: 'IP / UDP Transport',
                      value: `${transport.srcIp}:${transport.srcPort ?? '-'} -> ${transport.dstIp}:${transport.dstPort ?? '-'}`,
                    },
                  ]
                : []),
            ],
          },
          {
            name: 'GSMTAP Header (Um Voice Channel)',
            summary: `${chanLabel} · ${channelStr} · ${direction}`,
            fields: [
              { name: 'Version / Header Length', value: `v${gsmtap[0]} · ${hdrLen} bytes` },
              { name: 'Payload Type', value: '0x01 (GSM Um)' },
              { name: 'Channel Sub-Type', value: chanLabel },
              { name: 'ARFCN & Direction', value: `ARFCN ${arfcn} (${uplink ? 'Uplink 0x4000' : 'Downlink'})` },
              { name: 'Timeslot / Sub-Slot', value: `TS ${timeslot} / Sub-slot ${subSlot}` },
              { name: 'GSM Frame Number (FN)', value: String(gsmFn) },
              { name: 'RF Signal / SNR', value: `${signalDbm} dBm · SNR ${snrDb} dB` },
            ],
          },
          {
            name: 'GSM Voice Traffic Frame (TCH / Speech Codec)',
            summary: `${voiceInfo.codec} · ${body.length} bytes (20 ms speech frame)`,
            fields: [
              { name: 'Detected Codec', value: voiceInfo.codec },
              { name: 'Payload Size', value: `${body.length} bytes (${body.length * 8} bits)` },
              { name: 'Frame Header Magic', value: `0x${body[0].toString(16).padStart(2, '0').toUpperCase()}`, hex: body[0].toString(16).padStart(2, '0').toUpperCase() },
              { name: 'Cleartext Codec Signature', value: voiceInfo.isEncrypted ? 'Not detected (opaque or ciphered TCH burst)' : 'Verified cleartext speech frame header' },
              { name: 'Raw .gsm Exportable', value: voiceInfo.isExportableGsmFr ? 'Yes (standard 33-byte GSM 06.10 FR frame)' : 'No (requires codec-specific decoder)' },
              { name: 'Voice Payload Hex', value: payloadHex },
            ],
          },
        ],
      };
    }

    return row;
  }

  let l3: Uint8Array;
  let restOctets: Uint8Array | undefined;
  let lapdmHeader: Uint8Array | null = null;
  let isBroadcast = false;
  let segmentFrames: string[] = [String(pkt.frameNumber)];

  if (subType === 0x01 || subType === 0x02 || subType === 0x04 || subType === 0x05) {
    isBroadcast = true;
    const pseudoLen = (body[0] >> 2) & 0x3f;
    if (pseudoLen === 0 || body.length < 3) return null;
    const l3EndBcch = Math.min(body.length, 1 + pseudoLen);
    l3 = body.subarray(1, l3EndBcch);
    if (body.length > l3EndBcch) {
      restOctets = body.subarray(l3EndBcch);
    }
  } else {
    let lapdmStart = 0;
    if ((subType & 0x80) !== 0 && body.length > 5) {
      // SACCH has a 2-byte L1 header before the 3-byte LAPDm header
      lapdmStart = 2;
    }
    if (lapdmStart + 3 > body.length) return null;

    lapdmHeader = body.subarray(lapdmStart, lapdmStart + 3);
    const addr = lapdmHeader[0];
    const ctrl = lapdmHeader[1];
    const lenOctet = lapdmHeader[2];

    const ea = addr & 0x01;
    const sapi = (addr >> 2) & 0x07;
    const el = lenOctet & 0x01;
    const more = ((lenOctet >> 1) & 0x01) === 1;
    const l3Len = (lenOctet >> 2) & 0x3f;
    if (ea !== 1 || el !== 1) return null;

    const streamKey = `${uplink ? 'UL' : 'DL'}|${arfcn}|${timeslot}|${subSlot}|${subType & 0x7f}|SAPI:${sapi}`;
    const l3Start = lapdmStart + 3;
    const isSyntheticLong = body.length > 23;
    const l3End = isSyntheticLong
      ? body.length
      : Math.min(body.length, l3Start + l3Len);

    // Defensive L2 Fill-Frame Randomization check (3GPP TS 44.006 §5.2): detect static 0x2B padding octets
    if (!isSyntheticLong && body.length >= l3End + 4) {
      if (hasStatic2bFillPadding(body.subarray(l3End))) {
        row.staticFillFrame = true;
      }
    }

    // Classify LAPDm frame type (3GPP TS 44.006 §3.8)
    if ((ctrl & 0x01) === 0) {
      // I-Frame (Information frame — supports M=1..M=0 segmentation!)
      if (!isSyntheticLong && l3Len === 0) return null; // Fill frame
      const seg = body.subarray(l3Start, l3End);
      if (seg.length === 0) return null;

      if (isSyntheticLong) {
        l3 = seg;
      } else {
        const ns = (ctrl >> 1) & 0x07;
        const assembled = state.reassembler.processIFrame(
          streamKey,
          ns,
          more,
          seg,
          String(pkt.frameNumber),
          pkt.epochSec
        );
        if (!assembled) return null; // Buffered intermediate segment or ARQ retransmission
        l3 = assembled.l3;
        segmentFrames = assembled.segmentFrames;
      }
    } else if ((ctrl & 0x03) === 0x01) {
      // S-Frame (RR / RNR / REJ): carries no L3 payload; preserve active reassembly buffer
      return null;
    } else {
      // U-Frame (SABM, UA, DISC, DM, UI)
      const uType = ctrl & 0xef;
      if (uType === 0x2f) {
        // SABM: new LAPDm session; reset buffer and parse piggybacked L3 if L > 0
        state.reassembler.reset(streamKey);
        if (!isSyntheticLong && l3Len === 0) return null;
        l3 = body.subarray(l3Start, l3End);
      } else if (uType === 0x43 || uType === 0x0f) {
        // DISC / DM: tear down link
        state.reassembler.reset(streamKey);
        return null;
      } else if (uType === 0x63) {
        // UA: contention resolution echo — ignore to avoid duplicating SABM
        return null;
      } else if (uType === 0x03) {
        // UI (e.g. SACCH SI5/SI6, Measurement Report)
        if (!isSyntheticLong && l3Len === 0) return null;
        l3 = body.subarray(l3Start, l3End);
      } else {
        return null;
      }
    }
  }

  if (l3.length < 2) return null;
  const ok = dissectGsmLayer3(l3, row, restOctets);
  if (!ok) return null;

  if (segmentFrames.length > 1) {
    row.lapdmSegments = segmentFrames;
  }

  // Decide whether to build & retain full PacketDetailRecord (always keep ALL CC/SMS/MM/RR signaling
  // and first-seen/unique BCCH cell broadcasts; skip building redundant 200k identical BCCH/RF detail trees)
  const isBcch = row.protocolLayer === 'BCCH';
  let shouldBuildDetail = !isBcch;
  if (isBcch) {
    const siTag = row.sysInfo?.siType ?? '';
    const bcchKey = `${arfcn}|${siTag}|${row.mccs[0] ?? ''}|${row.mncs[0] ?? ''}|${row.lacs[0] ?? ''}|${row.cellIds[0] ?? ''}`;
    if (!state.seenBcchKeys.has(bcchKey)) {
      state.seenBcchKeys.add(bcchKey);
      shouldBuildDetail = true;
    }
  }
  if (row.rfMeasurement) {
    if (state.seenRfMeasDetails < 40) {
      state.seenRfMeasDetails += 1;
      shouldBuildDetail = true;
    } else {
      shouldBuildDetail = false;
    }
  }

  const isHighPriority =
    row.protocolLayer === 'SMS' ||
    row.protocolLayer === 'CC' ||
    Boolean(row.ussd) ||
    Boolean(row.gmmEvent) ||
    Boolean(row.pagingEntries?.some((p) => p.identityType === 'IMSI')) ||
    row.rrSc.length > 0 ||
    row.rands.length > 0 ||
    row.sress.length > 0 ||
    (!row.pagingEntries && (row.imsis.length > 0 || row.imeis.length > 0 || row.imeisvs.length > 0 || row.tmsis.length > 0));

  if (shouldBuildDetail && (isHighPriority || state.detailedPacketCount < 4000)) {
    state.detailedPacketCount += 1;
    const tsStr = formatUtcTimestamp(pkt.epochSec);
    const channelStr = `ARFCN:${arfcn} / TS:${timeslot} / SS:${subSlot}`;
    const direction: PacketDetailRecord['direction'] = uplink
      ? 'Uplink (MS -> BTS)'
      : 'Downlink (BTS -> MS)';

    const layers: PacketProtocolLayer[] = [
      {
        name: 'Frame & Link Layer',
        summary: `Frame #${pkt.frameNumber} · ${pkt.data.length} bytes on wire · ${transport.linkTypeLabel}`,
        fields: [
          { name: 'Frame Number', value: `#${pkt.frameNumber}` },
          { name: 'Arrival Time (UTC)', value: tsStr },
          { name: 'Captured Length', value: `${pkt.data.length} bytes` },
          { name: 'Encapsulation', value: transport.encapsulation },
          ...(transport.srcIp && transport.dstIp
            ? [
                {
                  name: 'IP / UDP Transport',
                  value: `${transport.srcIp}:${transport.srcPort ?? '-'} -> ${transport.dstIp}:${transport.dstPort ?? '-'}`,
                },
              ]
            : []),
        ],
      },
      {
        name: 'GSMTAP Header (Um Interface)',
        summary: `${GSMTAP_SUBTYPES[subType] ?? `SubType 0x${subType.toString(16)}`} · ${channelStr} · ${direction}`,
        fields: [
          { name: 'Version / Header Length', value: `v${gsmtap[0]} · ${hdrLen} bytes` },
          { name: 'Payload Type', value: '0x01 (GSM Um)' },
          { name: 'Channel Sub-Type', value: `${GSMTAP_SUBTYPES[subType] ?? 'Unknown'} (0x${subType.toString(16).padStart(2, '0')})` },
          { name: 'ARFCN & Direction', value: `ARFCN ${arfcn} (${uplink ? 'Uplink 0x4000' : 'Downlink'})` },
          { name: 'Timeslot / Sub-Slot', value: `TS ${timeslot} / Sub-slot ${subSlot}` },
          { name: 'GSM Frame Number (FN)', value: String(gsmFn) },
          { name: 'RF Signal / SNR', value: `${signalDbm} dBm · SNR ${snrDb} dB` },
        ],
      },
    ];

    if (lapdmHeader) {
      const addr = lapdmHeader[0];
      const ctrl = lapdmHeader[1];
      const lenOctet = lapdmHeader[2];
      const sapi = (addr >> 2) & 0x07;
      const cr = (addr >> 1) & 0x01;
      const l3LenField = (lenOctet >> 2) & 0x3f;
      const moreBit = (lenOctet >> 1) & 0x01;
      layers.push({
        name: 'Link Access Procedure, Channel Dm (LAPDm)',
        summary:
          segmentFrames.length > 1
            ? `Reassembled ${segmentFrames.length} I-frames (${l3.length} bytes) · SAPI ${sapi}`
            : `SAPI ${sapi} · Control 0x${ctrl.toString(16).padStart(2, '0')} · Length ${l3LenField}`,
        fields: [
          { name: 'Address Field', value: `SAPI=${sapi} (${sapi === 3 ? 'SMS' : 'RR/MM/CC'}), C/R=${cr}`, hex: addr.toString(16).padStart(2, '0').toUpperCase() },
          { name: 'Control Field', value: `0x${ctrl.toString(16).padStart(2, '0')} (${(ctrl & 1) === 0 ? `I-Frame N(S)=${(ctrl >> 1) & 7}` : 'U-Frame'})`, hex: ctrl.toString(16).padStart(2, '0').toUpperCase() },
          { name: 'Length Indicator', value: `L=${l3LenField} octets, M=${moreBit}`, hex: lenOctet.toString(16).padStart(2, '0').toUpperCase() },
          ...(segmentFrames.length > 1
            ? [
                {
                  name: 'Reassembled LAPDm Segments',
                  value: `${segmentFrames.length} segments (${l3.length} bytes): #${segmentFrames.join(', #')}`,
                },
              ]
            : []),
        ],
      });
    } else if (isBroadcast) {
      layers.push({
        name: 'RR Pseudo-Length Header (BCCH / CCCH)',
        summary: `Pseudo-Length ${(body[0] >> 2) & 0x3f} bytes`,
        fields: [
          { name: 'L2 Pseudo Length', value: String((body[0] >> 2) & 0x3f), hex: body[0].toString(16).padStart(2, '0').toUpperCase() },
        ],
      });
    }

    layers.push(...buildL3Layers(row, l3));

    row.packetDetail = {
      frameNumber: String(pkt.frameNumber),
      timestamp: tsStr,
      epochSec: pkt.epochSec,
      capturedBytes: pkt.data.length,
      linkTypeLabel: transport.linkTypeLabel,
      direction,
      protocolLayer: row.protocolLayer ?? 'OTHER',
      messageLabel: row.messageLabel ?? 'GSM Signaling',
      channel: channelStr,
      rawFrameHex: bytesToHex(pkt.data).toUpperCase(),
      gsmtapHex: bytesToHex(gsmtap).toUpperCase(),
      l3Hex: bytesToHex(l3).toUpperCase(),
      layers,
    };
  }

  return row;
}

/**
 * Parse `tshark -T fields -E header=y -E separator=\t` TSV export directly.
 */
function parseTsharkTsv(text: string): DissectedRow[] {
  const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) return [];
  const headers = lines[0].split('\t').map((h) => h.trim());
  const splitAgg = (s: string) => (s ? s.split('|').map((x) => x.trim()).filter(Boolean) : []);
  const parseInts = (s: string) =>
    splitAgg(s)
      .map((x) => parseIntAuto(x))
      .filter((n): n is number => n !== null);

  const rows: DissectedRow[] = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].split('\t');
    const rec: Record<string, string> = {};
    for (let j = 0; j < headers.length; j++) {
      rec[headers[j]] = (cols[j] ?? '').trim();
    }

    const mmTypes = parseInts(rec['gsm_a.dtap.msg_mm_type'] || '');
    const rrTypes = parseInts(rec['gsm_a.dtap.msg_rr_type'] || '');
    const ccTypes = parseInts(rec['gsm_a.dtap.msg_cc_type'] || '');
    const hasSms = Boolean(rec['gsm_sms.tp-oa'] || rec['gsm_sms.tp-da'] || rec['gsm_sms.sms_text'] || rec['gsm_sms.tp-ud']);
    const hasCall = Boolean(rec['gsm_a.dtap.clg_party_bcd_num'] || rec['gsm_a.dtap.cld_party_bcd_num'] || ccTypes.length);

    let protocolLayer: DissectedRow['protocolLayer'] = 'OTHER';
    if (hasSms) protocolLayer = 'SMS';
    else if (hasCall) protocolLayer = 'CC';
    else if (mmTypes.length) protocolLayer = 'MM';
    else if (rrTypes.length || rec['gsm_a.rr.sc']) protocolLayer = 'RR';
    else if (rec['gsm_a.lac'] || rec['e212.mcc']) protocolLayer = 'BCCH';

    const rowObj: DissectedRow = {
      frameNumber: rec['frame.number'] || String(i),
      timeEpoch: parseFloat(rec['frame.time_epoch'] || '0') || i,
      arfcn: splitAgg(rec['gsmtap.arfcn'] || '')[0],
      timeslot: splitAgg(rec['gsmtap.timeslot'] || '')[0],
      subSlot: splitAgg(rec['gsmtap.sub_slot'] || '')[0],
      protocolLayer,
      messageLabel: hasSms
        ? rec['gsm_sms.tp-oa'] ? 'SMS-DELIVER (MT)' : 'SMS-SUBMIT (MO)'
        : hasCall
          ? 'CC Setup'
          : mmTypes.length
            ? MM_MSG_TYPES[mmTypes[0]] ?? 'MM Signaling'
            : rrTypes.length
              ? 'RR Signaling'
              : 'GSM Signaling',
      mmTypes,
      rrTypes,
      ccTypes,
      idTypes: [
        ...parseInts(rec['gsm_a.id_type'] || ''),
        ...parseInts(rec['gsm_a.ie.mobileid.type'] || ''),
      ],
      imsis: splitAgg(rec['e212.imsi'] || ''),
      imeis: splitAgg(rec['gsm_a.imei'] || ''),
      imeisvs: splitAgg(rec['gsm_a.imeisv'] || ''),
      tmsis: splitAgg(rec['gsm_a.tmsi'] || '').map(normalizeTmsi),
      clgPartyBcd: splitAgg(rec['gsm_a.dtap.clg_party_bcd_num'] || ''),
      cldPartyBcd: splitAgg(rec['gsm_a.dtap.cld_party_bcd_num'] || ''),
      connectedPartyBcd: splitAgg(rec['gsm_a.dtap.conn_num'] || ''),
      msisdns: splitAgg(rec['e164.msisdn'] || ''),
      smsDirection: rec['gsm_sms.tp-oa'] ? 'MT' : rec['gsm_sms.tp-da'] ? 'MO' : 'UNKNOWN',
      smsSmsc: splitAgg(rec['gsm_a.rp.orig_addr'] || rec['gsm_a.rp.dest_addr'] || '')[0],
      smsOa: splitAgg(rec['gsm_sms.tp-oa'] || '')[0],
      smsDa: splitAgg(rec['gsm_sms.tp-da'] || '')[0],
      smsScts: splitAgg(rec['gsm_sms.tp-scts'] || '')[0],
      smsText: rec['gsm_sms.sms_text'] || '',
      smsTpUd: rec['gsm_sms.tp-ud'] || '',
      smsPid: splitAgg(rec['gsm_sms.tp-pid'] || '')[0],
      smsDcs: splitAgg(rec['gsm_sms.tp-dcs'] || '')[0],
      smsUdl: splitAgg(rec['gsm_sms.tp-udl'] || '')[0],
      smsUdhi: splitAgg(rec['gsm_sms.tp-udhi'] || '')[0],
      rrSc: parseInts(rec['gsm_a.rr.sc'] || ''),
      rrAlgId: parseInts(rec['gsm_a.rr.alg_id'] || ''),
      rands: splitAgg(rec['gsm_a.dtap.rand'] || ''),
      sress: splitAgg(rec['gsm_a.dtap.sres'] || ''),
      mccs: splitAgg(rec['e212.mcc'] || ''),
      mncs: splitAgg(rec['e212.mnc'] || ''),
      lacs: splitAgg(rec['gsm_a.lac'] || ''),
      cellIds: [
        ...splitAgg(rec['gsm_a.bssmap.cell_ci'] || ''),
        ...splitAgg(rec['gsm_a.rr.cell_id'] || ''),
      ],
    };

    const nonEmptyFields = Object.entries(rec)
      .filter(([, val]) => val.length > 0)
      .map(([name, value]) => ({ name, value }));

    rowObj.packetDetail = {
      frameNumber: rowObj.frameNumber,
      timestamp: formatUtcTimestamp(rowObj.timeEpoch),
      epochSec: rowObj.timeEpoch,
      capturedBytes: 0,
      linkTypeLabel: 'tshark -T fields TSV',
      direction: 'Unknown',
      protocolLayer: rowObj.protocolLayer ?? 'OTHER',
      messageLabel: rowObj.messageLabel ?? 'GSM Signaling',
      channel: rowObj.arfcn ? `ARFCN:${rowObj.arfcn} / TS:${rowObj.timeslot ?? '-'}` : 'TSV Stream',
      rawFrameHex: '',
      gsmtapHex: '',
      l3Hex: (rowObj.smsTpUd || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase(),
      layers: [
        {
          name: 'tshark Dissected Fields',
          summary: `${nonEmptyFields.length} populated fields`,
          fields: nonEmptyFields,
        },
      ],
    };
    rows.push(rowObj);
  }
  return rows;
}

export async function analyzeUploadedFile(file: File): Promise<ForensicsReport> {
  const lower = file.name.toLowerCase();

  if (lower.endsWith('.tsv') || lower.endsWith('.txt')) {
    const text = await file.text();
    const rows = parseTsharkTsv(text);
    if (rows.length === 0) {
      throw new Error('No GSM signaling rows found in TSV file. Ensure it includes tshark -E header=y column headers.');
    }
    return runForensicsAnalysis(rows, {
      sourceFile: file.name,
      sourceFormat: 'TSHARK_TSV',
      fileSizeBytes: file.size,
      totalPacketsInFile: rows.length,
    });
  }

  const buffer = await file.arrayBuffer();
  return analyzePcapBuffer(buffer, file.name);
}

export function analyzePcapBuffer(buffer: ArrayBuffer, fileName: string): ForensicsReport {
  const dissected: DissectedRow[] = [];
  const state: DissectState = {
    reassembler: new LapdmReassembler(),
    seenBcchKeys: new Set<string>(),
    seenRfMeasDetails: 0,
    detailedPacketCount: 0,
  };

  const { format, totalPackets } = streamBinaryCapture(buffer, (pkt) => {
    const row = dissectGsmtapPacket(pkt, state);
    if (row) dissected.push(row);
  });

  return runForensicsAnalysis(dissected, {
    sourceFile: fileName,
    sourceFormat: format,
    fileSizeBytes: buffer.byteLength,
    totalPacketsInFile: totalPackets,
  });
}
