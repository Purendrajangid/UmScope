import { useMemo, useState } from 'react';
import {
  arfcnToFrequency,
  decodeBcdDetailed,
  decodeSmsPayload,
  lookupTacVendor,
  timingAdvanceToMeters,
  unpackGsm7Septets,
} from '../engine/decoders';
import { analyzeVoiceFramePayload } from '../engine/voiceCodec';

export function ProtocolDecodersView() {
  // 1. BCD Decoder State
  const [bcdInput, setBcdInput] = useState('914151550591f9');
  const [bcdMode, setBcdMode] = useState<'auto' | 'ton' | 'raw'>('auto');

  const bcdResult = useMemo(() => {
    const force = bcdMode === 'auto' ? null : bcdMode === 'ton';
    return decodeBcdDetailed(bcdInput, force);
  }, [bcdInput, bcdMode]);

  // 2. SMS 7-Bit / UCS-2 Unpacker State
  const [smsHex, setSmsHex] = useState('E8329BFD4697D9EC37');
  const [smsDcs, setSmsDcs] = useState('0x00');
  const [smsUdl, setSmsUdl] = useState('');
  const [smsUdhi, setSmsUdhi] = useState(false);

  const smsDecoded = useMemo(() => {
    const res = decodeSmsPayload('', smsHex, smsDcs, smsUdl, smsUdhi ? '1' : '0');
    const udlNum = smsUdl.trim() ? Number(smsUdl) : null;
    const septetInfo =
      res.decoder === 'gsm7-fallback'
        ? unpackGsm7Septets(smsHex, smsUdhi, Number.isFinite(udlNum) ? udlNum : null)
        : null;
    return { ...res, septetInfo };
  }, [smsHex, smsDcs, smsUdl, smsUdhi]);

  // 3. IMEI TAC Lookup State
  const [imeiInput, setImeiInput] = useState('354406061234567');
  const tacResult = useMemo(() => lookupTacVendor(imeiInput), [imeiInput]);

  // 4. ARFCN Frequency & Timing Advance Calculator State
  const [arfcnInput, setArfcnInput] = useState('103');
  const [usePcs1900, setUsePcs1900] = useState(false);
  const [taInput, setTaInput] = useState(2);
  const arfcnInfo = useMemo(
    () => arfcnToFrequency(arfcnInput, usePcs1900),
    [arfcnInput, usePcs1900]
  );
  const taInfo = useMemo(() => timingAdvanceToMeters(taInput), [taInput]);

  // 5. Raw GSM Speech Frame Hex Analyzer State
  const [voiceHexInput, setVoiceHexInput] = useState(
    'D16275889BAEC1D4E7FA0D203346596C7F92A5B8CBDEF104172A3D506376899CAF'
  );
  const voiceDecoded = useMemo(
    () => analyzeVoiceFramePayload(voiceHexInput, ''),
    [voiceHexInput]
  );
  const voicePathD = useMemo(() => {
    const s = voiceDecoded.waveformSamples;
    if (s.length === 0) return '';
    return s
      .map((v, i) => {
        const x = (i / (s.length - 1)) * 560;
        const y = 36 - v * 30;
        return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  }, [voiceDecoded]);

  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          Interactive 3GPP Protocol Decoders
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Inspect raw hexadecimal fields from tshark or Wireshark frames directly using the same 3GPP TS 24.008 and TS 23.038 engines.
        </p>
      </div>

      {/* 1. 3GPP TS 24.008 BCD Nibble-Swap Decoder */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              1. 3GPP TS 24.008 BCD Nibble-Swap Decoder
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Swaps low/high nibbles per octet, strips 0xF padding, and parses TON/NPI + optional Octet 3a
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <button
              type="button"
              onClick={() => { setBcdInput('914151550591f9'); setBcdMode('auto'); }}
              className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              Intl +1415...
            </button>
            <button
              type="button"
              onClick={() => { setBcdInput('11804151550591f9'); setBcdMode('auto'); }}
              className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              With Octet 3a
            </button>
            <button
              type="button"
              onClick={() => { setBcdInput('1a2bf3'); setBcdMode('raw'); }}
              className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              USSD *1#23
            </button>
          </div>
        </div>

        <div className="p-5 space-y-5">
          <div className="flex flex-col md:flex-row gap-4">
            <div className="flex-1">
              <label htmlFor="bcd-hex" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
                Raw BCD Hex Octets
              </label>
              <input
                id="bcd-hex"
                type="text"
                value={bcdInput}
                onChange={(e) => setBcdInput(e.target.value)}
                placeholder="e.g. 91:41:51:55:05:91:f9"
                className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300"
              />
            </div>

            <div>
              <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
                TON/NPI Header
              </span>
              <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
                {([
                  ['auto', 'Auto'],
                  ['ton', 'Include TON/NPI'],
                  ['raw', 'Digits Only'],
                ] as const).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setBcdMode(key)}
                    className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                      bcdMode === key
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-3 border-t border-slate-200 dark:border-slate-800">
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Decoded Party Number</div>
              <div className="mt-1 text-lg font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                {bcdResult.decoded || '-'}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Type of Number (TON)</div>
              <div className="mt-1 text-sm font-mono text-slate-800 dark:text-slate-200">
                {bcdResult.tonLabel}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Numbering Plan (NPI) & Presentation</div>
              <div className="mt-1 text-sm font-mono text-slate-800 dark:text-slate-200">
                {bcdResult.npiLabel}
                {bcdResult.skippedOctet3a
                  ? ` · ${bcdResult.presentationLabel || 'Octet 3a present'}`
                  : ''}
              </div>
            </div>
          </div>

          {bcdResult.steps.length > 0 && (
            <div className="overflow-x-auto pt-2">
              <table className="w-full text-left border-collapse text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-1.5 pr-4">Octet</th>
                    <th className="py-1.5 pr-4">Low Nibble (1st)</th>
                    <th className="py-1.5 pr-4">High Nibble (2nd)</th>
                    <th className="py-1.5">Decoded Pair</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {bcdResult.steps.map((s, i) => (
                    <tr key={i}>
                      <td className="py-1.5 pr-4 text-slate-900 dark:text-slate-100">0x{s.octetHex}</td>
                      <td className="py-1.5 pr-4 text-slate-600 dark:text-slate-400">{s.lowNibble}</td>
                      <td className="py-1.5 pr-4 text-slate-600 dark:text-slate-400">{s.highNibble}</td>
                      <td className="py-1.5 font-semibold text-slate-900 dark:text-slate-100">{s.digits}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {/* 2. 3GPP TS 23.038 GSM 7-Bit / UCS-2 SMS Unpacker */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              2. 3GPP TS 23.038 GSM 7-Bit Septet & UCS-2 Unpacker
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Unpacks packed TP-UD octets with 0x1B extension table support, UDH fill-bit alignment, and UCS-2 UTF-16BE fallback
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <button
              type="button"
              onClick={() => { setSmsHex('E8329BFD4697D9EC37'); setSmsDcs('0x00'); setSmsUdl('10'); setSmsUdhi(false); }}
              className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              GSM-7 Sample
            </button>
            <button
              type="button"
              onClick={() => { setSmsHex('050003CC02019069'); setSmsDcs('0x00'); setSmsUdl('9'); setSmsUdhi(true); }}
              className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              UDH Concat Sample
            </button>
            <button
              type="button"
              onClick={() => { setSmsHex('00480065006C006C006F'); setSmsDcs('0x08'); setSmsUdl('10'); setSmsUdhi(false); }}
              className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              UCS-2 Sample
            </button>
          </div>
        </div>

        <div className="p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
            <div className="md:col-span-6">
              <label htmlFor="sms-hex" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
                Raw TP-UD Hex Payload
              </label>
              <input
                id="sms-hex"
                type="text"
                value={smsHex}
                onChange={(e) => setSmsHex(e.target.value)}
                className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300"
              />
            </div>

            <div className="md:col-span-2">
              <label htmlFor="sms-dcs" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
                TP-DCS
              </label>
              <select
                id="sms-dcs"
                value={smsDcs}
                onChange={(e) => setSmsDcs(e.target.value)}
                className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300"
              >
                <option value="0x00">0x00 (GSM-7)</option>
                <option value="0x04">0x04 (8-bit)</option>
                <option value="0x08">0x08 (UCS-2)</option>
              </select>
            </div>

            <div className="md:col-span-2">
              <label htmlFor="sms-udl" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
                TP-UDL (optional)
              </label>
              <input
                id="sms-udl"
                type="text"
                value={smsUdl}
                onChange={(e) => setSmsUdl(e.target.value)}
                placeholder="Auto"
                className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300"
              />
            </div>

            <div className="md:col-span-2 flex items-end pb-2">
              <label className="inline-flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={smsUdhi}
                  onChange={(e) => setSmsUdhi(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700"
                />
                UDH Present
              </label>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-col gap-2">
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Decoded SMS Text · Decoder: <span className="font-mono text-slate-700 dark:text-slate-300">{smsDecoded.decoder}</span>
              {smsDecoded.septetInfo && smsUdhi ? (
                <span> · UDH fill bits: {smsDecoded.septetInfo.fillBits}</span>
              ) : null}
            </div>
            <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md font-mono text-sm text-slate-900 dark:text-slate-100 break-words">
              {smsDecoded.text || '(empty)'}
            </div>
            {smsDecoded.septetInfo && smsDecoded.septetInfo.septets.length > 0 && (
              <div className="text-xs font-mono text-slate-500 dark:text-slate-400 break-all">
                Unpacked 7-bit septets ({smsDecoded.septetInfo.septets.length}):{' '}
                {smsDecoded.septetInfo.septets.map((v) => v.toString(16).padStart(2, '0')).join(' ')}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* 3. 8-Digit IMEI TAC Vendor Lookup & Luhn Validator */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            3. IMEI 8-Digit TAC Vendor Lookup & Luhn Check
          </h3>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Resolves common handset & cellular modem Type Allocation Codes with Reporting Body Identifier (RBI) fallback
          </p>
        </div>
        <div className="p-5 space-y-4">
          <div className="max-w-md">
            <label htmlFor="imei-input" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
              IMEI / IMEISV / 8-Digit TAC
            </label>
            <input
              id="imei-input"
              type="text"
              value={imeiInput}
              onChange={(e) => setImeiInput(e.target.value)}
              placeholder="e.g. 354406061234567"
              className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300"
            />
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 pt-3 border-t border-slate-200 dark:border-slate-800 text-sm">
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">TAC Prefix</div>
              <div className="mt-1 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                {tacResult.tac || '-'}
              </div>
            </div>
            <div className="md:col-span-2">
              <div className="text-xs text-slate-500 dark:text-slate-400">Identified Vendor / Model</div>
              <div className="mt-1 font-medium text-slate-900 dark:text-slate-100">{tacResult.vendor}</div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">15-Digit Luhn Checksum</div>
              <div className="mt-1 font-mono text-xs">
                {tacResult.luhnValid === null ? (
                  <span className="text-slate-500 dark:text-slate-400">N/A (not 15 digits)</span>
                ) : tacResult.luhnValid ? (
                  <span className="text-emerald-700 dark:text-emerald-400 font-medium">VALID</span>
                ) : (
                  <span className="text-amber-700 dark:text-amber-400 font-medium">INVALID CHECK DIGIT</span>
                )}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 4. ARFCN RF Frequency & Timing Advance Range Calculator */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              4. GSM ARFCN Carrier Frequency & Timing Advance Range Calculator
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Converts 3GPP TS 45.005 ARFCN channels to exact Uplink/Downlink MHz frequencies and estimates BTS distance from Timing Advance (TA 0–63)
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs">
            {[
              { label: 'ARFCN 51 (GSM900)', val: '51', pcs: false },
              { label: 'ARFCN 103 (BSNL 955.6M)', val: '103', pcs: false },
              { label: 'ARFCN 600 (DCS1800)', val: '600', pcs: false },
            ].map((p) => (
              <button
                key={p.label}
                type="button"
                onClick={() => {
                  setArfcnInput(p.val);
                  setUsePcs1900(p.pcs);
                }}
                className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <div className="p-5 grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* ARFCN Side */}
          <div className="space-y-4">
            <div className="flex items-end gap-4">
              <div className="flex-1">
                <label htmlFor="arfcn-calc" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
                  GSM ARFCN (0–1023)
                </label>
                <input
                  id="arfcn-calc"
                  type="number"
                  min={0}
                  max={1023}
                  value={arfcnInput}
                  onChange={(e) => setArfcnInput(e.target.value)}
                  className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300"
                />
              </div>
              <label className="inline-flex items-center gap-2 pb-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer select-none whitespace-nowrap">
                <input
                  type="checkbox"
                  checked={usePcs1900}
                  onChange={(e) => setUsePcs1900(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700"
                />
                PCS-1900 (512–810)
              </label>
            </div>

            <div className="grid grid-cols-3 gap-4 pt-3 border-t border-slate-200 dark:border-slate-800 text-sm">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">GSM Band</div>
                <div className="mt-1 font-mono font-medium text-slate-900 dark:text-slate-100">
                  {arfcnInfo.band}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">Downlink (BTS → MS)</div>
                <div className="mt-1 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                  {arfcnInfo.valid ? `${arfcnInfo.downlinkMhz} MHz` : '-'}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">Uplink (MS → BTS)</div>
                <div className="mt-1 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                  {arfcnInfo.valid ? `${arfcnInfo.uplinkMhz} MHz` : '-'}
                </div>
              </div>
            </div>
          </div>

          {/* Timing Advance Side */}
          <div className="space-y-4 lg:border-l lg:border-slate-200 lg:dark:border-slate-800 lg:pl-6">
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label htmlFor="ta-slider" className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  Timing Advance (TA 0–63)
                </label>
                <span className="font-mono tabular-nums text-xs font-semibold text-slate-900 dark:text-slate-100">
                  TA {taInfo.ta}
                </span>
              </div>
              <input
                id="ta-slider"
                type="range"
                min={0}
                max={63}
                value={taInput}
                onChange={(e) => setTaInput(Number(e.target.value))}
                className="w-full accent-slate-900 dark:accent-slate-200 cursor-pointer"
              />
            </div>

            <div className="grid grid-cols-2 gap-4 pt-3 border-t border-slate-200 dark:border-slate-800 text-sm">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">Estimated BTS Distance</div>
                <div className="mt-1 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                  {taInfo.label}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">Round-Trip Delay</div>
                <div className="mt-1 font-mono tabular-nums text-slate-800 dark:text-slate-200">
                  {taInfo.roundTripUs} µs
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 5. Raw GSM Speech Frame Bitstream & Waveform Analyzer */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              5. GSM Speech Frame Codec & Entropy Analyzer
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Paste any raw 20 ms TCH speech burst hex (GSM-FR 33B, GSM-EFR 31B, AMR-NB, GSM-HR) to inspect codec header, Shannon entropy, and synthesized waveform
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <button
              type="button"
              onClick={() => setVoiceHexInput('D16275889BAEC1D4E7FA0D203346596C7F92A5B8CBDEF104172A3D506376899CAF')}
              className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              GSM-FR (33B)
            </button>
            <button
              type="button"
              onClick={() => setVoiceHexInput('C43A7B2C5D1E3A7B2C5D1E3A7B2C5D1E3A7B2C5D1E3A7B2C5D1E3A7B2C5D1E')}
              className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              GSM-EFR (31B)
            </button>
          </div>
        </div>

        <div className="p-5 space-y-4">
          <div>
            <label htmlFor="voice-hex-input" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
              Raw Voice Frame Payload Hex
            </label>
            <input
              id="voice-hex-input"
              type="text"
              value={voiceHexInput}
              onChange={(e) => setVoiceHexInput(e.target.value)}
              className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 pt-3 border-t border-slate-200 dark:border-slate-800 text-sm">
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Detected Codec</div>
              <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                {voiceDecoded.codecFamily} ({voiceDecoded.byteLength} B)
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Magic Header</div>
              <div className="mt-1 font-mono tabular-nums text-slate-800 dark:text-slate-200">
                {voiceDecoded.magicHex}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Shannon Entropy</div>
              <div className="mt-1 font-mono tabular-nums text-slate-800 dark:text-slate-200">
                {voiceDecoded.shannonEntropy.toFixed(2)} bits/byte
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Structure Verdict</div>
              <div className="mt-1 font-mono text-xs text-slate-800 dark:text-slate-200">
                {voiceDecoded.entropyVerdict}
              </div>
            </div>
          </div>

          {voicePathD && (
            <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mb-1.5">
                Synthesized 20 ms Waveform (160 samples @ 8 kHz · RMS {(voiceDecoded.estimatedRms * 100).toFixed(1)}%)
              </div>
              <svg viewBox="0 0 560 72" className="w-full h-18">
                <line x1="0" y1="36" x2="560" y2="36" className="stroke-slate-200 dark:stroke-slate-800" strokeWidth="1" />
                <path
                  d={voicePathD}
                  fill="none"
                  className="stroke-slate-900 dark:stroke-slate-100"
                  strokeWidth="1.5"
                />
              </svg>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

