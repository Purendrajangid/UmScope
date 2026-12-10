import { hexToBytes, packGsm7Septets } from './decoders';

export interface SampleScenario {
  id: string;
  name: string;
  filename: string;
  description: string;
  buildPcap: () => Uint8Array;
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function encodeLai(mcc: string, mnc: string, lac: number): Uint8Array {
  const m1 = Number(mcc[0] ?? 0);
  const m2 = Number(mcc[1] ?? 0);
  const m3 = Number(mcc[2] ?? 0);
  const n1 = Number(mnc[0] ?? 0);
  const n2 = Number(mnc[1] ?? 0);
  const n3 = mnc.length >= 3 ? Number(mnc[2]) : 0x0f;
  return new Uint8Array([
    (m2 << 4) | m1,
    (n3 << 4) | m3,
    (n2 << 4) | n1,
    (lac >> 8) & 0xff,
    lac & 0xff,
  ]);
}

function encodeMobileIdentityDigits(digits: string, idType: 1 | 2 | 3): Uint8Array {
  const odd = digits.length % 2 === 1 ? 1 : 0;
  const bytes: number[] = [((Number(digits[0]) & 0x0f) << 4) | (odd << 3) | idType];
  for (let i = 1; i < digits.length; i += 2) {
    const low = Number(digits[i]) & 0x0f;
    const high = i + 1 < digits.length ? Number(digits[i + 1]) & 0x0f : 0x0f;
    bytes.push((high << 4) | low);
  }
  return new Uint8Array(bytes);
}

function encodeMobileIdentityTmsi(tmsiHex: string): Uint8Array {
  const raw = hexToBytes(tmsiHex.replace(/^0x/i, '').padStart(8, '0')).subarray(0, 4);
  return concatBytes(new Uint8Array([0xf4]), raw);
}

function encodeBcdPhone(phone: string, withOctet3a?: number): Uint8Array {
  const international = phone.startsWith('+');
  const digits = phone.replace(/^\+/, '');
  const baseTonNpi = international ? 0x91 : 0x81;
  const out: number[] =
    withOctet3a !== undefined ? [baseTonNpi & 0x7f, 0x80 | ((withOctet3a & 0x03) << 5)] : [baseTonNpi];
  for (let i = 0; i < digits.length; i += 2) {
    const low = parseInt(digits[i], 10) & 0x0f;
    const high = i + 1 < digits.length ? parseInt(digits[i + 1], 10) & 0x0f : 0x0f;
    out.push((high << 4) | low);
  }
  return new Uint8Array(out);
}

function encodeSmsAddress(addr: string): Uint8Array {
  // Alphanumeric sender ID (TON = 5 -> 0xD0)
  if (/[A-Za-z]/.test(addr)) {
    const packed = packGsm7Septets(addr);
    const semiOctets = Math.ceil((packed.udl * 7) / 4);
    return concatBytes(new Uint8Array([semiOctets, 0xd0]), packed.bytes);
  }
  const digits = addr.replace(/^\+/, '');
  const bcd = encodeBcdPhone(addr);
  return concatBytes(new Uint8Array([digits.length]), bcd);
}

function encodeSmsScts(yy: number, mm: number, dd: number, hh: number, mi: number, ss: number, tzQuarters = 0): Uint8Array {
  const s = (n: number) => ((n % 10) << 4) | Math.floor(n / 10);
  const absQ = Math.abs(tzQuarters);
  const tzByte = (((absQ % 10) << 4) | Math.floor(absQ / 10)) | (tzQuarters < 0 ? 0x08 : 0x00);
  return new Uint8Array([s(yy), s(mm), s(dd), s(hh), s(mi), s(ss), tzByte]);
}

function wrapGsmtapFrame(opts: {
  arfcn: number;
  uplink?: boolean;
  timeslot: number;
  subSlot: number;
  subType: number;
  l3: Uint8Array;
  restOctets?: Uint8Array;
  sapi?: number;
  pad2b?: boolean;
}): Uint8Array {
  const isCcchBroadcast =
    opts.subType === 0x01 ||
    opts.subType === 0x02 ||
    opts.subType === 0x04 ||
    opts.subType === 0x05;
  const isSacch = (opts.subType & 0x80) !== 0;

  let body: Uint8Array;
  if (isCcchBroadcast) {
    body = opts.restOctets
      ? concatBytes(new Uint8Array([((opts.l3.length & 0x3f) << 2) | 0x01]), opts.l3, opts.restOctets)
      : concatBytes(new Uint8Array([((opts.l3.length & 0x3f) << 2) | 0x01]), opts.l3);
  } else if (isSacch) {
    // SACCH: 2-byte L1 header + 3-byte LAPDm UI (ctrl=0x03) + L3
    body = concatBytes(
      new Uint8Array([0x05, 0x00, 0x03, 0x03, ((Math.min(opts.l3.length, 63) & 0x3f) << 2) | 0x01]),
      opts.l3
    );
  } else {
    const raw = concatBytes(
      new Uint8Array([
        opts.sapi === 3 ? 0x0f : 0x03,
        0x00,
        ((Math.min(opts.l3.length, 63) & 0x3f) << 2) | 0x01,
      ]),
      opts.l3
    );
    if (opts.pad2b && raw.length < 23) {
      const padded = new Uint8Array(23);
      padded.fill(0x2b);
      padded.set(raw, 0);
      body = padded;
    } else {
      body = raw;
    }
  }

  const arfcnField = (opts.arfcn & 0x3fff) | (opts.uplink ? 0x4000 : 0);
  const gsmtap = new Uint8Array(16);
  gsmtap[0] = 0x02;
  gsmtap[1] = 0x04;
  gsmtap[2] = 0x01;
  gsmtap[3] = opts.timeslot & 0x07;
  gsmtap[4] = (arfcnField >> 8) & 0xff;
  gsmtap[5] = arfcnField & 0xff;
  gsmtap[6] = 0xc4;
  gsmtap[7] = 0x14;
  gsmtap[12] = opts.subType;
  gsmtap[14] = opts.subSlot & 0x07;

  const udpPayload = concatBytes(gsmtap, body);
  const udpLen = 8 + udpPayload.length;
  const udp = new Uint8Array(8);
  udp[0] = 0xc3;
  udp[1] = 0x50;
  udp[2] = 0x12;
  udp[3] = 0x79;
  udp[4] = (udpLen >> 8) & 0xff;
  udp[5] = udpLen & 0xff;

  const ipLen = 20 + udpLen;
  const ip = new Uint8Array(20);
  ip[0] = 0x45;
  ip[2] = (ipLen >> 8) & 0xff;
  ip[3] = ipLen & 0xff;
  ip[8] = 64;
  ip[9] = 17;
  ip[12] = 127;
  ip[15] = 1;
  ip[16] = 127;
  ip[19] = 1;

  const eth = new Uint8Array(14);
  eth[12] = 0x08;
  eth[13] = 0x00;

  return concatBytes(eth, ip, udp, udpPayload);
}

function wrapVoiceFrame(opts: {
  arfcn: number;
  uplink?: boolean;
  timeslot: number;
  subSlot?: number;
  subType: number;
  fn: number;
  payload: Uint8Array;
}): Uint8Array {
  const arfcnField = (opts.arfcn & 0x3fff) | (opts.uplink ? 0x4000 : 0);
  const gsmtap = new Uint8Array(16);
  gsmtap[0] = 0x02;
  gsmtap[1] = 0x04;
  gsmtap[2] = 0x01;
  gsmtap[3] = opts.timeslot & 0x07;
  gsmtap[4] = (arfcnField >> 8) & 0xff;
  gsmtap[5] = arfcnField & 0xff;
  gsmtap[6] = 0xc2; // -62 dBm
  gsmtap[7] = 0x16; // 22 dB SNR
  gsmtap[8] = (opts.fn >>> 24) & 0xff;
  gsmtap[9] = (opts.fn >>> 16) & 0xff;
  gsmtap[10] = (opts.fn >>> 8) & 0xff;
  gsmtap[11] = opts.fn & 0xff;
  gsmtap[12] = opts.subType;
  gsmtap[14] = (opts.subSlot ?? 0) & 0x07;

  const udpPayload = concatBytes(gsmtap, opts.payload);
  const udpLen = 8 + udpPayload.length;
  const udp = new Uint8Array(8);
  udp[0] = 0xc3;
  udp[1] = 0x50;
  udp[2] = 0x12;
  udp[3] = 0x79;
  udp[4] = (udpLen >> 8) & 0xff;
  udp[5] = udpLen & 0xff;

  const ipLen = 20 + udpLen;
  const ip = new Uint8Array(20);
  ip[0] = 0x45;
  ip[2] = (ipLen >> 8) & 0xff;
  ip[3] = ipLen & 0xff;
  ip[8] = 64;
  ip[9] = 17;
  ip[12] = 127;
  ip[15] = 1;
  ip[16] = 127;
  ip[19] = 1;

  const eth = new Uint8Array(14);
  eth[12] = 0x08;
  eth[13] = 0x00;
  return concatBytes(eth, ip, udp, udpPayload);
}

function makeGsmFrSpeechFrame(seed: number): Uint8Array {
  // Valid 33-byte GSM 06.10 Full Rate frame (high nibble 0xD)
  const buf = new Uint8Array(33);
  buf[0] = 0xd0 | (seed & 0x0f);
  for (let i = 1; i < 33; i++) {
    buf[i] = (seed * 37 + i * 19 + 0x2a) & 0xff;
  }
  return buf;
}

const msgRrAssignCmd = (targetTs: number, arfcn: number, speechMode: number) =>
  new Uint8Array([
    0x06,
    0x2e, // RR Assignment Command
    (0x01 << 3) | (targetTs & 0x07), // TCH/F + ACCHs on targetTs
    (arfcn >> 8) & 0x03, // Non-hopping (H=0) + ARFCN high bits
    arfcn & 0xff, // ARFCN low bits
    0x05, // Power Command
    0x63,
    speechMode & 0xff, // Channel Mode IE
  ]);

const msgPagingReqType1 = (mi1: Uint8Array, mi2?: Uint8Array, chNeed = 0x10) =>
  mi2
    ? concatBytes(
        new Uint8Array([0x06, 0x21, chNeed, mi1.length]),
        mi1,
        new Uint8Array([0x17, mi2.length]),
        mi2
      )
    : concatBytes(new Uint8Array([0x06, 0x21, chNeed, mi1.length]), mi1);

const msgImmAssign = (ts: number, arfcn: number, ta: number, reqRef = 0x7b, isTch = false) =>
  new Uint8Array([
    0x06,
    0x3f, // RR Immediate Assignment
    0x00, // Dedicated CS mode
    ((isTch ? 0x01 : 0x08) << 3) | (ts & 0x07), // SDCCH/8 or TCH/F + TS
    (arfcn >> 8) & 0x03,
    arfcn & 0xff,
    reqRef & 0xff,
    0x42,
    0x11,
    ta & 0x3f, // Timing Advance (0..63)
    0x00, // Mobile Allocation length 0
  ]);

const msgUssd = (opts: { mt: 0x3b | 0x3a | 0x2a; opCode: 59 | 60 | 61; text: string }) => {
  const packed = packGsm7Septets(opts.text);
  const argSeq = concatBytes(
    new Uint8Array([0x04, 0x01, 0x0f, 0x04, packed.bytes.length]),
    packed.bytes
  );
  const invokeBody = concatBytes(
    new Uint8Array([0x02, 0x01, 0x01, 0x02, 0x01, opts.opCode, 0x30, argSeq.length]),
    argSeq
  );
  const facContent = concatBytes(new Uint8Array([0xa1, invokeBody.length]), invokeBody);
  return concatBytes(new Uint8Array([0x0b, opts.mt, 0x1c, facContent.length]), facContent);
};

function buildPcapFile(frames: Array<{ epochSec: number; data: Uint8Array }>): Uint8Array {
  const gh = new Uint8Array(24);
  const gdv = new DataView(gh.buffer);
  gdv.setUint32(0, 0xa1b2c3d4, true);
  gdv.setUint16(4, 2, true);
  gdv.setUint16(6, 4, true);
  gdv.setUint32(16, 65535, true);
  gdv.setUint32(20, 1, true);

  const parts: Uint8Array[] = [gh];
  for (const f of frames) {
    const ph = new Uint8Array(16);
    const pdv = new DataView(ph.buffer);
    const sec = Math.floor(f.epochSec);
    const usec = Math.floor((f.epochSec - sec) * 1e6);
    pdv.setUint32(0, sec, true);
    pdv.setUint32(4, usec, true);
    pdv.setUint32(8, f.data.length, true);
    pdv.setUint32(12, f.data.length, true);
    parts.push(ph, f.data);
  }
  return concatBytes(...parts);
}

// --- L3 Message Builders ---
function encodeArfcnBitmap0(arfcns: number[]): Uint8Array {
  const out = new Uint8Array(16);
  for (const a of arfcns) {
    if (a >= 121 && a <= 124) {
      out[0] |= 1 << (a - 121);
    } else if (a >= 1 && a <= 120) {
      const byteIdx = 15 - Math.floor((a - 1) / 8);
      const bit = (a - 1) % 8;
      out[byteIdx] |= 1 << bit;
    }
  }
  return out;
}

const msgSi1 = (caArfcns: number[]) =>
  concatBytes(new Uint8Array([0x06, 0x19]), encodeArfcnBitmap0(caArfcns), new Uint8Array([0x00, 0x00, 0x00]));

const msgSi2 = (neighborArfcns: number[]) =>
  concatBytes(new Uint8Array([0x06, 0x1a]), encodeArfcnBitmap0(neighborArfcns), new Uint8Array([0xff, 0x00, 0x00, 0x00]));

const msgSi3 = (ci: number, mcc: string, mnc: string, lac: number, t3212DeciHours = 10, radioLinkTimeoutCode = 4) =>
  concatBytes(
    new Uint8Array([0x06, 0x1b, (ci >> 8) & 0xff, ci & 0xff]),
    encodeLai(mcc, mnc, lac),
    new Uint8Array([0x41, 0x03, t3212DeciHours & 0xff, 0x10 | (radioLinkTimeoutCode & 0x0f), 0x00, 0x00, 0x00, 0x00, 0x00])
  );

const makeSi3RestOctets = (croDb: number) =>
  new Uint8Array([0x80 | ((Math.floor(croDb / 2)) & 0x3f), 0x2b, 0x2b, 0x2b]);

const msgMeasReport = (rxlevFullDbm: number, rxlevSubDbm: number, rxqualFull: number, rxqualSub: number, neighborCount: number) => {
  const fullCode = Math.max(0, Math.min(63, Math.round(rxlevFullDbm + 110)));
  const subCode = Math.max(0, Math.min(63, Math.round(rxlevSubDbm + 110)));
  const nc = Math.max(0, Math.min(6, neighborCount));
  return new Uint8Array([
    0x06,
    0x15,
    fullCode & 0x3f,
    subCode & 0x3f,
    ((rxqualFull & 0x07) << 4) | ((rxqualSub & 0x07) << 1) | ((nc >> 2) & 0x01),
    (nc & 0x03) << 6,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]);
};

const msgGmmAttachReq = (mi: Uint8Array, mcc: string, mnc: string, lac: number, rac: number) =>
  concatBytes(
    new Uint8Array([0x08, 0x01, 0x02, 0x19, 0x00, 0x01, 0x0a, 0x00, mi.length]),
    mi,
    encodeLai(mcc, mnc, lac),
    new Uint8Array([rac & 0xff])
  );

const msgGmmRauReq = (mcc: string, mnc: string, lac: number, rac: number) =>
  concatBytes(new Uint8Array([0x08, 0x08, 0x00]), encodeLai(mcc, mnc, lac), new Uint8Array([rac & 0xff]));

const msgIdReq = (idType: 1 | 2 | 3 | 4) => new Uint8Array([0x05, 0x18, idType]);

const msgIdResp = (mi: Uint8Array) =>
  concatBytes(new Uint8Array([0x05, 0x19, mi.length]), mi);

const msgLuReq = (mcc: string, mnc: string, lac: number, mi: Uint8Array) =>
  concatBytes(new Uint8Array([0x05, 0x08, 0x00]), encodeLai(mcc, mnc, lac), new Uint8Array([0x33, mi.length]), mi);

const msgLuAccept = (mcc: string, mnc: string, lac: number, tmsiHex: string) => {
  const mi = encodeMobileIdentityTmsi(tmsiHex);
  return concatBytes(new Uint8Array([0x05, 0x02]), encodeLai(mcc, mnc, lac), new Uint8Array([0x17, mi.length]), mi);
};

const msgTmsiRealloc = (mcc: string, mnc: string, lac: number, tmsiHex: string) => {
  const mi = encodeMobileIdentityTmsi(tmsiHex);
  return concatBytes(new Uint8Array([0x05, 0x1a]), encodeLai(mcc, mnc, lac), new Uint8Array([mi.length]), mi);
};

const msgCipherCmd = (sc: 0 | 1, algId: number) =>
  new Uint8Array([0x06, 0x35, ((algId & 0x07) << 1) | (sc & 0x01)]);

const msgAuthReq = (randHex: string) =>
  concatBytes(new Uint8Array([0x05, 0x12, 0x00]), hexToBytes(randHex).subarray(0, 16));

const msgAuthResp = (sresHex: string) =>
  concatBytes(new Uint8Array([0x05, 0x14]), hexToBytes(sresHex).subarray(0, 4));

const msgCcSetup = (calling: string, called: string, ti = 0, clgPresentation?: number) => {
  const clg = encodeBcdPhone(calling, clgPresentation);
  const cld = encodeBcdPhone(called);
  return concatBytes(
    new Uint8Array([((ti & 0x07) << 4) | 0x03, 0x05, 0x5c, clg.length]),
    clg,
    new Uint8Array([0x5e, cld.length]),
    cld
  );
};

const msgCcAlerting = (ti = 0) => new Uint8Array([((ti & 0x07) << 4) | 0x03, 0x01]);

const msgCcConnect = (ti = 0, connectedNum?: string) => {
  if (!connectedNum) return new Uint8Array([((ti & 0x07) << 4) | 0x03, 0x07]);
  const cn = encodeBcdPhone(connectedNum);
  return concatBytes(new Uint8Array([((ti & 0x07) << 4) | 0x03, 0x07, 0x4c, cn.length]), cn);
};

const msgCcDisconnect = (ti = 0, cause = 16) =>
  new Uint8Array([((ti & 0x07) << 4) | 0x03, 0x25, 0x02, 0xe0, 0x80 | (cause & 0x7f)]);

const msgSmsDeliver = (opts: {
  sender: string;
  smsc?: string;
  text: string;
  ucs2?: boolean;
  pid?: number;
  dcs?: number;
  tzQuarters?: number;
}) => {
  const oa = encodeSmsAddress(opts.sender);
  const scts = encodeSmsScts(26, 12, 9, 10, 42, 15, opts.tzQuarters ?? 0);
  const pid = opts.pid ?? 0x00;
  let dcs = opts.dcs ?? 0x00;
  let ud: Uint8Array;
  let udl: number;

  if (opts.ucs2) {
    dcs = opts.dcs ?? 0x08;
    const buf = new Uint8Array(opts.text.length * 2);
    for (let i = 0; i < opts.text.length; i++) {
      const code = opts.text.charCodeAt(i);
      buf[i * 2] = (code >> 8) & 0xff;
      buf[i * 2 + 1] = code & 0xff;
    }
    ud = buf;
    udl = buf.length;
  } else {
    const packed = packGsm7Septets(opts.text);
    ud = packed.bytes;
    udl = packed.udl;
  }

  const tpdu = concatBytes(
    new Uint8Array([0x04]),
    oa,
    new Uint8Array([pid, dcs]),
    scts,
    new Uint8Array([udl]),
    ud
  );
  const smscBcd = opts.smsc ? encodeBcdPhone(opts.smsc) : new Uint8Array(0);
  const rp = concatBytes(
    new Uint8Array([0x01, 0x01, smscBcd.length]),
    smscBcd,
    new Uint8Array([0x00, tpdu.length]),
    tpdu
  );
  return concatBytes(new Uint8Array([0x09, 0x01, rp.length]), rp);
};

const msgSmsSubmit = (opts: { recipient: string; smsc?: string; text: string }) => {
  const da = encodeSmsAddress(opts.recipient);
  const packed = packGsm7Septets(opts.text);
  const tpdu = concatBytes(
    new Uint8Array([0x01, 0x07]),
    da,
    new Uint8Array([0x00, 0x00, packed.udl]),
    packed.bytes
  );
  const smscBcd = opts.smsc ? encodeBcdPhone(opts.smsc) : new Uint8Array(0);
  const rp = concatBytes(
    new Uint8Array([0x00, 0x02, 0x00, smscBcd.length]),
    smscBcd,
    new Uint8Array([tpdu.length]),
    tpdu
  );
  return concatBytes(new Uint8Array([0x09, 0x01, rp.length]), rp);
};

// ==============================================================================
// Built-In Forensic Lab Scenarios (Real Binary PCAPs)
// ==============================================================================

export const SAMPLE_SCENARIOS: SampleScenario[] = [
  {
    id: 'rogue-bts',
    name: 'Rogue BTS, Silent SMS & COMP128 Replay',
    filename: 'rogue_bts_imsi_catcher.pcap',
    description:
      'Active IMSI-catcher indicators: test PLMN 001-01, LAC churn, A5/0 & A5/2 downgrades, replayed RAND challenges, MO/MT voice setups with call lifecycles, cleartext OTP SMS from alphanumeric sender, and a Type 0 Silent SMS ping.',
    buildPcap: () => {
      const t0 = 1765284000;
      const frames: Array<{ epochSec: number; data: Uint8Array }> = [
        { epochSec: t0 + 0.05, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi1([51, 55, 59]) }) },
        { epochSec: t0 + 0.08, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi2([42, 48, 63]) }) },
        { epochSec: t0 + 0.1, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi3(1001, '001', '01', 0x0001, 1, 3), restOctets: makeSi3RestOctets(40) }) },
        { epochSec: t0 + 1.0, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgIdReq(1), pad2b: true }) },
        { epochSec: t0 + 1.2, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgIdResp(encodeMobileIdentityDigits('001010123456789', 1)), pad2b: true }) },
        { epochSec: t0 + 1.4, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgIdReq(2), pad2b: true }) },
        { epochSec: t0 + 1.6, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgIdResp(encodeMobileIdentityDigits('354406061234567', 2)) }) },
        { epochSec: t0 + 2.0, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgIdReq(1) }) },
        { epochSec: t0 + 2.4, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgLuAccept('001', '01', 0x0001, '0xdeadbeef') }) },
        { epochSec: t0 + 2.8, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgCipherCmd(0, 0), pad2b: true }) },
        { epochSec: t0 + 3.5, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgAuthReq('4f9c2a1b88d0e3417a09c5f213b6e804') }) },
        { epochSec: t0 + 3.8, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgAuthResp('8e3a91c4') }) },
        { epochSec: t0 + 4.2, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgAuthReq('4f9c2a1b88d0e3417a09c5f213b6e804') }) },
        { epochSec: t0 + 4.5, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgAuthResp('8e3a91c4') }) },
        // Second subscriber downgraded to A5/2
        { epochSec: t0 + 5.0, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 2, subType: 0x07, l3: msgLuReq('001', '01', 0x0001, encodeMobileIdentityDigits('310410987654321', 1)) }) },
        { epochSec: t0 + 5.3, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 2, subType: 0x07, l3: msgTmsiRealloc('001', '01', 0x0001, '0x7a41c092') }) },
        { epochSec: t0 + 5.5, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 2, subType: 0x07, l3: msgIdResp(encodeMobileIdentityDigits('861107039988771', 2)) }) },
        { epochSec: t0 + 5.8, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 2, subType: 0x07, l3: msgCipherCmd(1, 1), pad2b: true }) },
        { epochSec: t0 + 6.0, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 2, subType: 0x07, l3: msgGmmAttachReq(encodeMobileIdentityDigits('310410987654321', 1), '001', '01', 0x0001, 1) }) },
        // SACCH Measurement Reports during call
        { epochSec: t0 + 6.2, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 0, subType: 0x87, l3: msgMeasReport(-56, -58, 0, 0, 2) }) },
        // Call 1 (MO Outgoing on A5/0 cleartext): Setup -> Alerting -> RR Assignment (TCH/F TS 3) -> Connect -> TCH Voice Frames -> Disconnect (14.2s)
        { epochSec: t0 + 6.4, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgCcSetup('+14155550199', '+447700900123', 1, 0) }) },
        { epochSec: t0 + 7.2, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgCcAlerting(1), pad2b: true }) },
        { epochSec: t0 + 7.6, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgRrAssignCmd(3, 51, 0x01) }) },
        { epochSec: t0 + 8.0, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgCcConnect(1, '+447700900123') }) },
        // Cleartext GSM-FR (TS 06.10) voice frames captured on TCH/F TS 3 (Downlink & Uplink)
        ...Array.from({ length: 6 }, (_, i) => ({
          epochSec: t0 + 8.1 + i * 0.02,
          data: wrapVoiceFrame({ arfcn: 51, uplink: false, timeslot: 3, subType: 0x10, fn: 102400 + i * 4, payload: makeGsmFrSpeechFrame(i + 1) }),
        })),
        ...Array.from({ length: 4 }, (_, i) => ({
          epochSec: t0 + 8.11 + i * 0.02,
          data: wrapVoiceFrame({ arfcn: 51, uplink: true, timeslot: 3, subType: 0x10, fn: 102401 + i * 4, payload: makeGsmFrSpeechFrame(i + 11) }),
        })),
        { epochSec: t0 + 10.4, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 3, subSlot: 0, subType: 0x89, l3: msgMeasReport(-61, -63, 1, 1, 3) }) },
        { epochSec: t0 + 14.0, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 3, subSlot: 0, subType: 0x89, l3: msgMeasReport(-68, -70, 2, 2, 2) }) },
        { epochSec: t0 + 22.2, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgCcDisconnect(1, 16), pad2b: true }) },
        // Call 2 (MT Incoming with Restricted CLIR presentation on A5/2): Setup -> Disconnect (User Busy 17)
        { epochSec: t0 + 9.0, data: wrapGsmtapFrame({ arfcn: 51, uplink: false, timeslot: 1, subSlot: 2, subType: 0x07, l3: msgCcSetup('+12025550188', '+14155550177', 2, 1) }) },
        { epochSec: t0 + 11.5, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 2, subType: 0x07, l3: msgCcDisconnect(2, 17), pad2b: true }) },
        // Critical SMS 1: Cleartext OTP from Alphanumeric Sender ID over A5/0
        { epochSec: t0 + 12.1, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, sapi: 3, l3: msgSmsDeliver({ sender: 'BANK-OTP', smsc: '+14045550001', text: 'Your login OTP code is 482910. Valid 5 min [€500 wire].', tzQuarters: -32 }) }) },
        // Critical SMS 2: Type 0 Silent Ping SMS (TP-PID = 0x40)
        { epochSec: t0 + 13.0, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 0, subType: 0x07, sapi: 3, l3: msgSmsDeliver({ sender: '+447700900999', smsc: '+447700900001', text: ' ', pid: 0x40, dcs: 0x00 }) }) },
        // Critical SMS 3: Class 0 Flash SMS with URL over A5/2
        { epochSec: t0 + 13.8, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 1, subSlot: 2, subType: 0x07, sapi: 3, l3: msgSmsDeliver({ sender: '+14155550142', smsc: '+14045550001', text: 'Verify account reset at https://portal.example.net/auth', dcs: 0x10 }) }) },
        // MO Outgoing SMS over A5/2
        { epochSec: t0 + 14.5, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 2, subType: 0x07, sapi: 3, l3: msgSmsSubmit({ recipient: '+12025550177', smsc: '+14045550001', text: 'Confirmed arrival at Sector 4 gate.' }) }) },
        // Paging Requests (Rogue BTS paging by permanent IMSI + TMSI) & Immediate Assignments (Timing Advance)
        { epochSec: t0 + 0.4, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x05, l3: msgPagingReqType1(encodeMobileIdentityDigits('001010123456789', 1), encodeMobileIdentityTmsi('0xdeadbeef'), 0x10) }) },
        { epochSec: t0 + 0.6, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x04, l3: msgImmAssign(1, 51, 0, 0x4a, false) }) },
        { epochSec: t0 + 0.8, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x05, l3: msgPagingReqType1(encodeMobileIdentityDigits('310410987654321', 1), undefined, 0x20) }) },
        { epochSec: t0 + 4.9, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x04, l3: msgImmAssign(1, 51, 1, 0x6c, false) }) },
        // Cleartext USSD session (*#21# call forwarding query & response over A5/0)
        { epochSec: t0 + 14.9, data: wrapGsmtapFrame({ arfcn: 51, uplink: true, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgUssd({ mt: 0x3b, opCode: 59, text: '*#21#' }) }) },
        { epochSec: t0 + 15.2, data: wrapGsmtapFrame({ arfcn: 51, uplink: false, timeslot: 1, subSlot: 0, subType: 0x07, l3: msgUssd({ mt: 0x2a, opCode: 61, text: 'Call Forwarding Unconditional: Not Active' }) }) },
        // Rapidly shifting LAC broadcasts on same ARFCN 51
        { epochSec: t0 + 16.0, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi3(1002, '001', '01', 0x0002, 1, 3), restOctets: makeSi3RestOctets(40) }) },
        { epochSec: t0 + 17.5, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi3(1003, '001', '01', 0x0003, 1, 3), restOctets: makeSi3RestOctets(40) }) },
        { epochSec: t0 + 19.0, data: wrapGsmtapFrame({ arfcn: 51, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi3(1004, '001', '01', 0x0004, 1, 3), restOctets: makeSi3RestOctets(40) }) },
      ];
      return buildPcapFile(frames);
    },
  },
  {
    id: 'nominal-a53',
    name: 'Nominal Commercial A5/3 Network',
    filename: 'nominal_a53_network.pcap',
    description:
      'Healthy production 2G capture with A5/3 (KASUMI) encryption, unique RAND/SRES authentication vectors, stable commercial PLMN/LAC/CI, completed encrypted call, and clean SMS delivery.',
    buildPcap: () => {
      const t0 = 1765291200;
      const frames: Array<{ epochSec: number; data: Uint8Array }> = [
        { epochSec: t0 + 0.05, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi1([62, 66, 70, 74]) }) },
        { epochSec: t0 + 0.08, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi2([58, 60, 64, 68, 72]) }) },
        { epochSec: t0 + 0.1, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi3(28410, '262', '01', 0x4b12, 20, 7), restOctets: makeSi3RestOctets(4) }) },
        { epochSec: t0 + 0.9, data: wrapGsmtapFrame({ arfcn: 62, uplink: true, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgLuReq('262', '01', 0x4b12, encodeMobileIdentityTmsi('0x19a04c21')) }) },
        { epochSec: t0 + 1.3, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgAuthReq('a31f7c8904e21b60d9554201f8a21c33') }) },
        { epochSec: t0 + 1.6, data: wrapGsmtapFrame({ arfcn: 62, uplink: true, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgAuthResp('c41b70e2') }) },
        { epochSec: t0 + 1.9, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgCipherCmd(1, 2) }) },
        { epochSec: t0 + 2.3, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgIdReq(2) }) },
        { epochSec: t0 + 2.5, data: wrapGsmtapFrame({ arfcn: 62, uplink: true, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgIdResp(encodeMobileIdentityDigits('350892615543219', 2)) }) },
        { epochSec: t0 + 2.8, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgTmsiRealloc('262', '01', 0x4b12, '0x9b22f104') }) },
        { epochSec: t0 + 3.1, data: wrapGsmtapFrame({ arfcn: 62, uplink: true, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgGmmRauReq('262', '01', 0x4b12, 12) }) },
        // Encrypted MO Voice Call (signaling-only capture with TCH Assignment handoff, 0 voice frames)
        { epochSec: t0 + 3.4, data: wrapGsmtapFrame({ arfcn: 62, uplink: true, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgCcSetup('+491701122334', '+493012345678', 0, 0) }) },
        { epochSec: t0 + 3.8, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgRrAssignCmd(4, 62, 0x41) }) },
        { epochSec: t0 + 4.1, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgCcConnect(0, '+493012345678') }) },
        { epochSec: t0 + 7.5, data: wrapGsmtapFrame({ arfcn: 62, uplink: true, timeslot: 4, subSlot: 0, subType: 0x89, l3: msgMeasReport(-74, -75, 0, 0, 5) }) },
        { epochSec: t0 + 12.0, data: wrapGsmtapFrame({ arfcn: 62, uplink: true, timeslot: 4, subSlot: 0, subType: 0x89, l3: msgMeasReport(-78, -79, 1, 0, 4) }) },
        { epochSec: t0 + 18.6, data: wrapGsmtapFrame({ arfcn: 62, uplink: true, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgCcDisconnect(0, 16) }) },
        { epochSec: t0 + 0.5, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 0, subSlot: 0, subType: 0x05, l3: msgPagingReqType1(encodeMobileIdentityTmsi('0x19a04c21'), undefined, 0x10) }) },
        { epochSec: t0 + 0.7, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 0, subSlot: 0, subType: 0x04, l3: msgImmAssign(1, 62, 3, 0x2e, false) }) },
        { epochSec: t0 + 19.5, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi3(28410, '262', '01', 0x4b12, 20, 7), restOctets: makeSi3RestOctets(4) }) },
        { epochSec: t0 + 20.2, data: wrapGsmtapFrame({ arfcn: 62, timeslot: 1, subSlot: 1, subType: 0x07, sapi: 3, l3: msgSmsDeliver({ sender: '+491701234567', smsc: '+491710760000', text: 'Routine tower handover test completed OK.', tzQuarters: 4 }) }) },
        { epochSec: t0 + 21.0, data: wrapGsmtapFrame({ arfcn: 62, uplink: true, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgUssd({ mt: 0x3b, opCode: 59, text: '*100#' }) }) },
        { epochSec: t0 + 21.3, data: wrapGsmtapFrame({ arfcn: 62, uplink: false, timeslot: 1, subSlot: 1, subType: 0x07, l3: msgUssd({ mt: 0x2a, opCode: 61, text: 'Prepaid Balance: 24.50 EUR' }) }) },
      ];
      return buildPcapFile(frames);
    },
  },
  {
    id: 'legacy-a51',
    name: 'Legacy A5/1 & Multi-Subscriber Audit',
    filename: 'legacy_a51_audit.pcap',
    description:
      'Legacy operator trace demonstrating A5/1 weak encryption warnings, static 0x2B L2 fill-frame risk, multiple handsets (Google Pixel, Nokia), MO/MT BCD voice calls, and both GSM 7-bit & UCS-2 SMS payloads.',
    buildPcap: () => {
      const t0 = 1765295000;
      const frames: Array<{ epochSec: number; data: Uint8Array }> = [
        { epochSec: t0 + 0.05, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi1([104, 108, 112]) }) },
        { epochSec: t0 + 0.08, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi2([96, 100, 116, 120]) }) },
        { epochSec: t0 + 0.1, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 0, subSlot: 0, subType: 0x01, l3: msgSi3(4120, '234', '15', 0x22a0, 10, 5), restOctets: makeSi3RestOctets(8) }) },
        { epochSec: t0 + 1.0, data: wrapGsmtapFrame({ arfcn: 104, uplink: true, timeslot: 2, subSlot: 0, subType: 0x07, l3: msgLuReq('234', '15', 0x22a0, encodeMobileIdentityDigits('234150918273645', 1)) }) },
        { epochSec: t0 + 1.3, data: wrapGsmtapFrame({ arfcn: 104, uplink: true, timeslot: 2, subSlot: 0, subType: 0x07, l3: msgIdResp(encodeMobileIdentityDigits('356139824410293', 2)) }) },
        { epochSec: t0 + 1.6, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 2, subSlot: 0, subType: 0x07, l3: msgAuthReq('91bc042f8810aa34fe921077c3114b09') }) },
        { epochSec: t0 + 1.9, data: wrapGsmtapFrame({ arfcn: 104, uplink: true, timeslot: 2, subSlot: 0, subType: 0x07, l3: msgAuthResp('4a9021ef'), pad2b: true }) },
        { epochSec: t0 + 2.2, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 2, subSlot: 0, subType: 0x07, l3: msgCipherCmd(1, 0), pad2b: true }) },
        { epochSec: t0 + 2.5, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 2, subSlot: 0, subType: 0x07, l3: msgLuAccept('234', '15', 0x22a0, '0x5512ab90'), pad2b: true }) },
        { epochSec: t0 + 3.2, data: wrapGsmtapFrame({ arfcn: 104, uplink: true, timeslot: 2, subSlot: 0, subType: 0x07, l3: msgCcSetup('+447700900412', '+442079460958', 0, 0) }) },
        { epochSec: t0 + 4.0, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 2, subSlot: 0, subType: 0x07, l3: msgCcConnect(0, '+442079460958') }) },
        { epochSec: t0 + 8.5, data: wrapGsmtapFrame({ arfcn: 104, uplink: true, timeslot: 2, subSlot: 0, subType: 0x87, l3: msgMeasReport(-82, -84, 2, 1, 4) }) },
        { epochSec: t0 + 16.5, data: wrapGsmtapFrame({ arfcn: 104, uplink: true, timeslot: 2, subSlot: 0, subType: 0x07, l3: msgCcDisconnect(0, 16), pad2b: true }) },
        { epochSec: t0 + 5.0, data: wrapGsmtapFrame({ arfcn: 104, uplink: true, timeslot: 2, subSlot: 3, subType: 0x07, l3: msgLuReq('234', '15', 0x22a0, encodeMobileIdentityDigits('234150554433221', 1)) }) },
        { epochSec: t0 + 5.3, data: wrapGsmtapFrame({ arfcn: 104, uplink: true, timeslot: 2, subSlot: 3, subType: 0x07, l3: msgIdResp(encodeMobileIdentityDigits('353214011122334', 2)) }) },
        { epochSec: t0 + 5.7, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 2, subSlot: 3, subType: 0x07, l3: msgCipherCmd(1, 0), pad2b: true }) },
        { epochSec: t0 + 6.0, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 2, subSlot: 3, subType: 0x07, l3: msgTmsiRealloc('234', '15', 0x22a0, '0x3c8100f4') }) },
        { epochSec: t0 + 6.8, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 2, subSlot: 3, subType: 0x07, sapi: 3, l3: msgSmsDeliver({ sender: '+447700900881', smsc: '+447785016005', text: 'UCS-2 Alert: Signal audit complete — OK', ucs2: true }) }) },
        { epochSec: t0 + 7.5, data: wrapGsmtapFrame({ arfcn: 104, timeslot: 2, subSlot: 0, subType: 0x07, sapi: 3, l3: msgSmsDeliver({ sender: 'VODAFONE', smsc: '+447785016005', text: 'Your 2FA verification code: 739204' }) }) },
      ];
      return buildPcapFile(frames);
    },
  },
];
