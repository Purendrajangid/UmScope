import { hexToBytes } from './decoders';

export interface GsmFrSubframeParams {
  subframeIndex: number;
  timeRangeMs: string;
  ltpLagNc: number;
  pitchHz: number;
  ltpGainBc: number;
  gridMc: number;
  blockAmpXmaxc: number;
  rpePulses: number[];
  rmsEnergy: number;
}

export interface VoiceFrameAnalysis {
  codecFamily: 'GSM-FR' | 'GSM-EFR' | 'GSM-HR' | 'AMR-NB' | 'RAW-TCH';
  byteLength: number;
  bitLength: number;
  magicHex: string;
  shannonEntropy: number; // 0..8 bits/byte
  oneBitRatio: number; // 0..1
  estimatedRms: number; // 0..1 normalized
  entropyVerdict: 'Cleartext Speech Structure' | 'Moderate Entropy / Compressed' | 'High Entropy (Likely Ciphered / Noise)';
  larcCoefficients?: number[]; // GSM-FR 8 LARc coefficients
  frSubframes?: GsmFrSubframeParams[];
  codecFields: Array<{ name: string; value: string; bitRange?: string }>;
  waveformSamples: number[]; // Normalized -1..1 samples (160 samples = 20ms @ 8kHz)
  byteSegments: Array<{ start: number; end: number; label: string; tone: 'magic' | 'header' | 'sf1' | 'sf2' | 'sf3' | 'sf4' | 'payload' }>;
}

class BitReader {
  private bytes: Uint8Array;
  private bitOffset = 0;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  read(count: number): number {
    let val = 0;
    for (let i = 0; i < count; i++) {
      const byteIdx = this.bitOffset >> 3;
      const bitInByte = 7 - (this.bitOffset & 7);
      const bit = byteIdx < this.bytes.length ? (this.bytes[byteIdx] >> bitInByte) & 1 : 0;
      val = (val << 1) | bit;
      this.bitOffset += 1;
    }
    return val;
  }
}

const AMR_MODE_TABLE: Record<number, { mode: string; bitrate: string; classABits: number; totalSpeechBits: number }> = {
  0: { mode: 'MR475', bitrate: '4.75 kbps', classABits: 42, totalSpeechBits: 95 },
  1: { mode: 'MR515', bitrate: '5.15 kbps', classABits: 49, totalSpeechBits: 103 },
  2: { mode: 'MR59', bitrate: '5.90 kbps', classABits: 55, totalSpeechBits: 118 },
  3: { mode: 'MR67', bitrate: '6.70 kbps', classABits: 58, totalSpeechBits: 134 },
  4: { mode: 'MR74', bitrate: '7.40 kbps', classABits: 61, totalSpeechBits: 148 },
  5: { mode: 'MR795', bitrate: '7.95 kbps', classABits: 75, totalSpeechBits: 159 },
  6: { mode: 'MR102', bitrate: '10.2 kbps', classABits: 65, totalSpeechBits: 204 },
  7: { mode: 'MR122', bitrate: '12.2 kbps', classABits: 81, totalSpeechBits: 244 },
  8: { mode: 'AMR SID', bitrate: '1.80 kbps (CNG)', classABits: 39, totalSpeechBits: 39 },
  15: { mode: 'NO_DATA', bitrate: '0 kbps (DTX)', classABits: 0, totalSpeechBits: 0 },
};

function computeBitMetrics(bytes: Uint8Array): { entropy: number; oneBitRatio: number } {
  if (bytes.length === 0) return { entropy: 0, oneBitRatio: 0 };
  const freq = new Uint32Array(256);
  let ones = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    freq[b] += 1;
    // Brian Kernighan popcount
    let x = b;
    while (x) {
      x &= x - 1;
      ones += 1;
    }
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / bytes.length;
      entropy -= p * Math.log2(p);
    }
  }
  return {
    entropy: Math.round(entropy * 100) / 100,
    oneBitRatio: Math.round((ones / (bytes.length * 8)) * 1000) / 1000,
  };
}

/**
 * Decode a single GSM speech / TCH payload into codec parameters, bit metrics,
 * byte-map segments, and a 160-sample (20 ms @ 8 kHz) acoustic waveform approximation.
 */
export function analyzeVoiceFramePayload(
  payloadHex: string,
  codecLabel = ''
): VoiceFrameAnalysis {
  const bytes = hexToBytes(payloadHex);
  const { entropy, oneBitRatio } = computeBitMetrics(bytes);
  const magicHex = bytes.length > 0 ? `0x${bytes[0].toString(16).padStart(2, '0').toUpperCase()}` : '0x00';

  // 1) GSM 06.10 Full Rate (33 bytes, magic high nibble 0xD)
  if (bytes.length === 33 && (bytes[0] & 0xf0) === 0xd0) {
    const br = new BitReader(bytes);
    const magic = br.read(4);
    const larcBits = [6, 6, 5, 5, 4, 4, 3, 3];
    const larcCoefficients = larcBits.map((bits) => br.read(bits));

    const frSubframes: GsmFrSubframeParams[] = [];
    const waveformSamples: number[] = [];

    for (let sf = 0; sf < 4; sf++) {
      const rawNc = br.read(7);
      const ltpLagNc = Math.max(40, Math.min(120, rawNc || 40));
      const ltpGainBc = br.read(2);
      const gridMc = br.read(2);
      const blockAmpXmaxc = br.read(6);
      const rpePulses: number[] = [];
      for (let p = 0; p < 13; p++) {
        rpePulses.push(br.read(3));
      }

      // Convert GSM 06.10 logarithmic xmaxc (0..63) to linear scale (0.08..1.0)
      const gain = 0.08 + 0.92 * Math.pow(blockAmpXmaxc / 63, 1.35);
      const pitchHz = Math.round((8000 / ltpLagNc) * 10) / 10;

      // Reconstruct 40 samples (5 ms @ 8 kHz) from 13 RPE pulses on grid Mc + LTP pitch modulation
      let sqSum = 0;
      const sfSamples = new Array<number>(40).fill(0);
      for (let i = 0; i < 40; i++) {
        const pulsePos = i - gridMc;
        let excit = 0;
        if (pulsePos >= 0 && pulsePos % 3 === 0) {
          const pIdx = Math.floor(pulsePos / 3);
          if (pIdx < 13) {
            excit = ((rpePulses[pIdx] - 3.5) / 3.5) * gain;
          }
        }
        // Smooth vocal-tract interpolation + pitch carrier from Nc & LARc[0]
        const prev = i > 0 ? sfSamples[i - 1] : 0;
        const larcBias = ((larcCoefficients[0] - 32) / 64) * 0.28;
        const pitchWave = Math.sin((2 * Math.PI * (sf * 40 + i)) / ltpLagNc) * (0.14 + ltpGainBc * 0.06) * gain;
        const val = Math.max(-1, Math.min(1, excit * 0.72 + prev * (0.38 + larcBias) + pitchWave));
        sfSamples[i] = val;
        sqSum += val * val;
      }

      const rmsEnergy = Math.round(Math.sqrt(sqSum / 40) * 1000) / 1000;
      waveformSamples.push(...sfSamples);
      frSubframes.push({
        subframeIndex: sf + 1,
        timeRangeMs: `${sf * 5}–${(sf + 1) * 5} ms`,
        ltpLagNc,
        pitchHz,
        ltpGainBc,
        gridMc,
        blockAmpXmaxc,
        rpePulses,
        rmsEnergy,
      });
    }

    const estimatedRms =
      Math.round(
        (frSubframes.reduce((s, f) => s + f.rmsEnergy, 0) / frSubframes.length) * 1000
      ) / 1000;

    return {
      codecFamily: 'GSM-FR',
      byteLength: 33,
      bitLength: 264,
      magicHex: `0x${magic.toString(16).toUpperCase()} (${magicHex})`,
      shannonEntropy: entropy,
      oneBitRatio,
      estimatedRms,
      entropyVerdict: 'Cleartext Speech Structure',
      larcCoefficients,
      frSubframes,
      codecFields: [
        { name: 'Frame Signature', value: '0xD (GSM 06.10 Full Rate RPE-LTP)', bitRange: 'Bits 0–3' },
        { name: 'Speech Frame Payload', value: '260 speech bits (13.0 kbps · 20 ms frame)', bitRange: 'Bits 4–263' },
        { name: 'LARc[1..8] Vocal Tract', value: larcCoefficients.join(', '), bitRange: 'Bits 4–39 (36 bits)' },
        { name: 'Subframe Pitch Range', value: `${Math.min(...frSubframes.map((f) => f.pitchHz)).toFixed(0)}–${Math.max(...frSubframes.map((f) => f.pitchHz)).toFixed(0)} Hz`, bitRange: '4 × 5 ms subframes' },
        { name: 'Mean Block Amplitude (xmaxc)', value: `${(frSubframes.reduce((s, f) => s + f.blockAmpXmaxc, 0) / 4).toFixed(1)} / 63`, bitRange: '6 bits × 4' },
        { name: 'Channel Error Protection', value: 'Class 1a (50b CRC) · Class 1b (132b) · Class 2 (78b)', bitRange: '3GPP TS 45.003' },
      ],
      waveformSamples,
      byteSegments: [
        { start: 0, end: 0, label: 'Magic + LARc[1]', tone: 'magic' },
        { start: 1, end: 4, label: 'LARc[2..8] LPC', tone: 'header' },
        { start: 5, end: 11, label: 'Subframe 1 (0–5ms)', tone: 'sf1' },
        { start: 12, end: 18, label: 'Subframe 2 (5–10ms)', tone: 'sf2' },
        { start: 19, end: 25, label: 'Subframe 3 (10–15ms)', tone: 'sf3' },
        { start: 26, end: 32, label: 'Subframe 4 (15–20ms)', tone: 'sf4' },
      ],
    };
  }

  // 2) GSM 06.60 Enhanced Full Rate (31 bytes, magic high nibble 0xC)
  if (bytes.length === 31 && (bytes[0] & 0xf0) === 0xc0) {
    const br = new BitReader(bytes);
    const magic = br.read(4);
    const lsf1 = br.read(7);
    const lsf2 = br.read(8);
    const lsf3 = br.read(9);
    const lsf4 = br.read(8);
    const lsf5 = br.read(6);

    const waveformSamples = buildEnvelopeWaveformFromBytes(bytes.subarray(5), 160, 0.85);
    const rms = computeWaveformRms(waveformSamples);

    return {
      codecFamily: 'GSM-EFR',
      byteLength: 31,
      bitLength: 248,
      magicHex: `0x${magic.toString(16).toUpperCase()} (${magicHex})`,
      shannonEntropy: entropy,
      oneBitRatio,
      estimatedRms: rms,
      entropyVerdict: 'Cleartext Speech Structure',
      codecFields: [
        { name: 'Frame Signature', value: '0xC (GSM 06.60 Enhanced Full Rate ACELP)', bitRange: 'Bits 0–3' },
        { name: 'Speech Frame Payload', value: '244 speech bits (12.2 kbps · 20 ms frame)', bitRange: 'Bits 4–247' },
        { name: 'LSF Submatrices [1..5]', value: `${lsf1}, ${lsf2}, ${lsf3}, ${lsf4}, ${lsf5}`, bitRange: 'Bits 4–41 (38 bits)' },
        { name: 'ACELP Excitation', value: '4 × 5 ms algebraic fixed-codebook subframes', bitRange: 'Bits 42–247' },
        { name: 'Channel Error Protection', value: 'Class 1a (65b) · Class 1b (117b) · Class 2 (62b)', bitRange: '3GPP TS 45.003' },
      ],
      waveformSamples,
      byteSegments: [
        { start: 0, end: 0, label: 'Magic + LSF1', tone: 'magic' },
        { start: 1, end: 5, label: 'LSF Quantizer (38b)', tone: 'header' },
        { start: 6, end: 11, label: 'ACELP SF1', tone: 'sf1' },
        { start: 12, end: 17, label: 'ACELP SF2', tone: 'sf2' },
        { start: 18, end: 23, label: 'ACELP SF3', tone: 'sf3' },
        { start: 24, end: 30, label: 'ACELP SF4', tone: 'sf4' },
      ],
    };
  }

  // 3) AMR-NB (TS 26.101 / RFC 4867)
  if (codecLabel.includes('AMR') && bytes.length >= 2) {
    const ft0 = (bytes[0] >> 3) & 0x0f;
    const useSecondByte = !AMR_MODE_TABLE[ft0] && bytes.length >= 2;
    const toc = useSecondByte ? bytes[1] : bytes[0];
    const ft = (toc >> 3) & 0x0f;
    const qBit = (toc >> 2) & 0x01;
    const info = AMR_MODE_TABLE[ft] ?? { mode: `FT ${ft}`, bitrate: 'Variable', classABits: 0, totalSpeechBits: bytes.length * 8 };
    const speechStart = useSecondByte ? 2 : 1;
    const waveformSamples = buildEnvelopeWaveformFromBytes(bytes.subarray(speechStart), 160, 0.8);

    return {
      codecFamily: 'AMR-NB',
      byteLength: bytes.length,
      bitLength: bytes.length * 8,
      magicHex,
      shannonEntropy: entropy,
      oneBitRatio,
      estimatedRms: computeWaveformRms(waveformSamples),
      entropyVerdict: 'Cleartext Speech Structure',
      codecFields: [
        { name: 'AMR Mode (FT)', value: `${info.mode} (${info.bitrate})`, bitRange: `FT = ${ft}` },
        { name: 'Frame Quality (Q)', value: qBit === 1 ? '1 (Good Speech Frame)' : '0 (Severely Damaged / Bad Frame)', bitRange: 'ToC Bit 5' },
        { name: 'Class A Protected Bits', value: `${info.classABits} / ${info.totalSpeechBits} bits`, bitRange: '3GPP TS 26.101' },
        { name: 'Payload Bytes', value: `${bytes.length} bytes (ToC + speech payload)`, bitRange: `Bytes 0–${bytes.length - 1}` },
      ],
      waveformSamples,
      byteSegments: [
        { start: 0, end: speechStart - 1, label: 'AMR CMR / ToC', tone: 'magic' },
        { start: speechStart, end: bytes.length - 1, label: `${info.mode} Speech Payload`, tone: 'payload' },
      ],
    };
  }

  // 4) GSM 06.20 Half Rate (14–15 bytes)
  if (bytes.length === 14 || bytes.length === 15 || codecLabel.includes('GSM-HR')) {
    const hdrLen = bytes.length === 15 ? 1 : 0;
    const waveformSamples = buildEnvelopeWaveformFromBytes(bytes.subarray(hdrLen), 160, 0.78);
    return {
      codecFamily: 'GSM-HR',
      byteLength: bytes.length,
      bitLength: bytes.length * 8,
      magicHex,
      shannonEntropy: entropy,
      oneBitRatio,
      estimatedRms: computeWaveformRms(waveformSamples),
      entropyVerdict: 'Cleartext Speech Structure',
      codecFields: [
        { name: 'Codec Standard', value: 'GSM 06.20 Half Rate VSELP (5.6 kbps)', bitRange: '112 speech bits' },
        { name: 'Framing', value: bytes.length === 15 ? 'RFC 5993 ToC + 14-byte HR payload' : 'Raw 14-byte HR payload', bitRange: `Bytes 0–${bytes.length - 1}` },
        { name: 'Channel Error Protection', value: 'Class 1 (95 bits) · Class 2 (17 bits)', bitRange: '3GPP TS 45.003' },
      ],
      waveformSamples,
      byteSegments: [
        ...(hdrLen > 0 ? [{ start: 0, end: 0, label: 'RFC 5993 ToC', tone: 'magic' as const }] : []),
        { start: hdrLen, end: Math.min(bytes.length - 1, hdrLen + 3), label: 'LPC / R0 Energy', tone: 'header' },
        { start: Math.min(bytes.length - 1, hdrLen + 4), end: bytes.length - 1, label: 'VSELP Subframes (4 × 5ms)', tone: 'payload' },
      ],
    };
  }

  // 5) Raw / Encrypted TCH Traffic Burst
  const waveformSamples = buildEnvelopeWaveformFromBytes(bytes, 160, 0.65);
  const entropyVerdict: VoiceFrameAnalysis['entropyVerdict'] =
    entropy >= 4.4
      ? 'High Entropy (Likely Ciphered / Noise)'
      : entropy >= 3.2
        ? 'Moderate Entropy / Compressed'
        : 'Cleartext Speech Structure';

  return {
    codecFamily: 'RAW-TCH',
    byteLength: bytes.length,
    bitLength: bytes.length * 8,
    magicHex,
    shannonEntropy: entropy,
    oneBitRatio,
    estimatedRms: computeWaveformRms(waveformSamples),
    entropyVerdict,
    codecFields: [
      { name: 'Payload Classification', value: codecLabel || 'Opaque / Ciphered TCH Traffic', bitRange: `Bytes 0–${Math.max(0, bytes.length - 1)}` },
      { name: 'Known Codec Magic', value: 'None (no 0xD GSM-FR / 0xC GSM-EFR / AMR ToC header)', bitRange: 'Byte 0' },
      { name: 'Ciphering Assessment', value: entropy >= 4.4 ? 'High byte entropy consistent with A5/1 or A5/3 keystream' : 'Structured / low-entropy TCH payload', bitRange: 'Statistical' },
    ],
    waveformSamples,
    byteSegments: [
      { start: 0, end: Math.max(0, bytes.length - 1), label: 'Raw TCH Traffic Burst', tone: 'payload' },
    ],
  };
}

function buildEnvelopeWaveformFromBytes(bytes: Uint8Array, sampleCount: number, scale: number): number[] {
  if (bytes.length === 0) return new Array<number>(sampleCount).fill(0);
  const out = new Array<number>(sampleCount);
  for (let i = 0; i < sampleCount; i++) {
    const pos = (i / sampleCount) * bytes.length;
    const idx = Math.min(bytes.length - 1, Math.floor(pos));
    const nextIdx = Math.min(bytes.length - 1, idx + 1);
    const frac = pos - idx;
    const v0 = (bytes[idx] - 127.5) / 127.5;
    const v1 = (bytes[nextIdx] - 127.5) / 127.5;
    const interp = v0 * (1 - frac) + v1 * frac;
    const carrier = Math.sin((i / sampleCount) * Math.PI * 16) * 0.22;
    out[i] = Math.max(-1, Math.min(1, (interp * 0.78 + carrier) * scale));
  }
  return out;
}

function computeWaveformRms(samples: number[]): number {
  if (samples.length === 0) return 0;
  let sum = 0;
  for (let i = 0; i < samples.length; i++) sum += samples[i] * samples[i];
  return Math.round(Math.sqrt(sum / samples.length) * 1000) / 1000;
}

/**
 * Compute per-frame RMS energy bars across a list of voice frames for stream-level oscilloscope overview.
 */
export function buildStreamEnergySeries(
  frames: Array<{ frame: string; payloadHex: string; codec: string; gsmFn: number; signalDbm: number }>
): Array<{ frame: string; gsmFn: number; signalDbm: number; rms: number; entropy: number }> {
  return frames.map((f) => {
    const a = analyzeVoiceFramePayload(f.payloadHex, f.codec);
    return {
      frame: f.frame,
      gsmFn: f.gsmFn,
      signalDbm: f.signalDbm,
      rms: a.estimatedRms,
      entropy: a.shannonEntropy,
    };
  });
}
