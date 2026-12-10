import { useMemo, useState } from 'react';
import {
  AudioWaveform,
  Check,
  Copy,
  Download,
  FileSearch,
  PhoneCall,
  PhoneIncoming,
  PhoneOutgoing,
  Search,
} from 'lucide-react';
import { hexToBytes } from '../engine/decoders';
import type {
  CallRecord,
  ForensicsReport,
  PacketInspectRequest,
  SmsRecord,
  TchAssignmentRecord,
  VoiceFrameRecord,
  VoiceStreamSummary,
} from '../engine/types';
import {
  formatAllSmsAsText,
  formatCallAsText,
  formatSmsAsText,
} from '../engine/textFormatters';
import { severityTextClass } from './OverviewView';
import type { VoiceModalTarget } from './VoiceWaveformModal';

interface CallsSmsViewProps {
  report: ForensicsReport;
  alertsOnly: boolean;
  onInspectPacket: (req: PacketInspectRequest) => void;
  onInspectVoiceModal?: (target: VoiceModalTarget) => void;
}

function isCriticalSms(s: SmsRecord): boolean {
  return (
    s.isSilentType0 ||
    s.isFlashClass0 ||
    s.hasSensitiveContent ||
    s.cipherRisk !== 'OK'
  );
}

function downloadTextFile(content: string, filename: string) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function downloadRawGsmFr(hexFrames: string[], filename: string) {
  const totalBytes = hexFrames.reduce((sum, h) => sum + Math.floor(h.length / 2), 0);
  const out = new Uint8Array(totalBytes);
  let off = 0;
  for (const hex of hexFrames) {
    const chunk = hexToBytes(hex);
    out.set(chunk, off);
    off += chunk.length;
  }
  const blob = new Blob([out], { type: 'audio/x-gsm' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function buildVoiceStreamInspectRequest(vs: VoiceStreamSummary): PacketInspectRequest {
  return {
    frame: vs.firstFrame,
    title: `Voice Traffic Stream ${vs.id} (${vs.codec})`,
    subtitle: `${vs.channelType} · ARFCN ${vs.arfcn} / TS ${vs.timeslot} · ${vs.direction}`,
    severity: vs.cipherRisk,
    relatedFrames: vs.sampleFrames.length > 0 ? vs.sampleFrames : [vs.firstFrame],
    findingSummary: [
      { label: 'GSMTAP Channel', value: vs.channelType },
      { label: 'Detected Speech Codec', value: vs.codec },
      { label: 'ARFCN / Timeslot', value: `ARFCN ${vs.arfcn} · TS ${vs.timeslot} · SS ${vs.subSlot}` },
      { label: 'Direction', value: vs.direction },
      { label: 'Voice Frames / Est. Audio', value: `${vs.frameCount} frames (~${vs.estimatedDurationSec.toFixed(2)}s @ 20ms/frame)` },
      { label: 'Total Voice Payload', value: `${vs.totalPayloadBytes.toLocaleString()} bytes` },
      { label: 'Frame Range', value: `#${vs.firstFrame} .. #${vs.lastFrame}` },
      { label: 'Ciphering & Risk', value: `${vs.cipherState} (${vs.cipherRisk})` },
      { label: 'Average RF Signal', value: `${vs.avgSignalDbm} dBm` },
      { label: 'Raw .gsm Audio Export', value: vs.isExportableGsmFr ? `Available (${vs.gsmFrHexFrames.length} GSM 06.10 FR frames)` : 'Not GSM-FR' },
    ],
  };
}

function buildVoiceFrameInspectRequest(vf: VoiceFrameRecord): PacketInspectRequest {
  return {
    frame: vf.frame,
    title: `Voice Data Frame #${vf.frame} (${vf.codec})`,
    subtitle: `${vf.channelType} · ARFCN ${vf.arfcn} / TS ${vf.timeslot} · FN ${vf.gsmFn}`,
    severity: vf.cipherRisk,
    findingSummary: [
      { label: 'GSMTAP Channel', value: vf.channelType },
      { label: 'Detected Codec', value: vf.codec },
      { label: 'Direction', value: vf.direction },
      { label: 'ARFCN / TS / FN', value: `ARFCN ${vf.arfcn} · TS ${vf.timeslot} · FN ${vf.gsmFn}` },
      { label: 'Payload Size', value: `${vf.payloadBytes} bytes (${vf.payloadBytes * 8} bits)` },
      { label: 'RF Signal / SNR', value: `${vf.signalDbm} dBm · SNR ${vf.snrDb} dB` },
      { label: 'Cipher State', value: `${vf.cipherState} (${vf.cipherRisk})` },
      { label: 'Voice Payload Hex', value: vf.payloadHex },
    ],
  };
}

function buildTchAssignmentInspectRequest(ta: TchAssignmentRecord): PacketInspectRequest {
  return {
    frame: ta.frame,
    title: `RR Assignment Command (${ta.targetChannelType} · TS ${ta.targetTimeslot})`,
    subtitle: `Handoff from ${ta.sourceChannel} -> ${ta.speechMode}`,
    severity: 'INFO',
    findingSummary: [
      { label: 'Source Signaling Channel', value: ta.sourceChannel },
      { label: 'Assigned Traffic Channel', value: `${ta.targetChannelType} · Timeslot ${ta.targetTimeslot}` },
      {
        label: 'RF Allocation',
        value: ta.hopping
          ? `Frequency Hopping (MAIO ${ta.maio ?? '-'}, HSN ${ta.hsn ?? '-'})`
          : `Non-Hopping ARFCN ${ta.targetArfcn ?? '-'}`,
      },
      { label: 'Speech / Channel Mode', value: ta.speechMode },
      { label: 'Cipher State at Handoff', value: ta.cipherState },
    ],
  };
}

export function buildSmsInspectRequest(s: SmsRecord, index?: number): PacketInspectRequest {
  const flags: string[] = [];
  if (s.isSilentType0) flags.push('SILENT TYPE 0 (TP-PID 0x40)');
  if (s.isFlashClass0) flags.push('FLASH CLASS 0');
  flags.push(...s.sensitiveFlags);

  const summary = [
    { label: 'Direction', value: s.direction },
    { label: 'Sender (TP-OA)', value: s.sender || '-' },
    { label: 'Recipient (TP-DA)', value: s.recipient || s.subscriber || '-' },
    { label: 'SMSC (RP-Address)', value: s.smsc || 'Not signaled' },
    { label: 'SCTS Timestamp', value: s.scts || s.timestamp },
    { label: 'TP-PID / TP-DCS', value: `${s.tpPid} / ${s.tpDcs} (${s.encoding} · ${s.messageClass})` },
    { label: 'Ciphering State', value: `${s.cipherState} (${s.cipherRisk})` },
    { label: 'Security Flags', value: flags.length > 0 ? flags.join(', ') : 'Nominal' },
    { label: 'Decoded Message', value: s.text || '(empty user data)' },
    { label: 'Raw TP-UD Hex', value: s.rawHex ? s.rawHex.toUpperCase() : '-' },
  ];

  if (s.relatedFrames && s.relatedFrames.length > 1) {
    summary.splice(1, 0, {
      label: 'LAPDm Segments',
      value: `${s.relatedFrames.length} frames (${s.relatedFrames.map((f) => `#${f}`).join(', ')})`,
    });
  }
  if (s.multipartInfo) {
    summary.splice(6, 0, {
      label: 'Multipart UDH',
      value: s.multipartInfo,
    });
  }

  return {
    frame: s.frame,
    title: `GSM SMS Discovery (${s.direction})`,
    subtitle: `${s.sender || 'Local Handset'} -> ${s.recipient || s.subscriber || 'Local Handset'}`,
    severity: s.isSilentType0 ? 'CRITICAL' : s.cipherRisk,
    relatedFrames: s.relatedFrames && s.relatedFrames.length > 0 ? s.relatedFrames : [s.frame],
    findingSummary: summary,
    textDossier: formatSmsAsText(s, index),
  };
}

export function buildCallInspectRequest(
  c: CallRecord,
  focusFrame?: string
): PacketInspectRequest {
  const summary = [
    { label: 'Calling Party (0x5C)', value: `${c.callingNumber || '-'} (${c.callingTon})` },
    { label: 'CLIR Presentation', value: c.callingPresentation || 'Default' },
    { label: 'Called Party (0x5E)', value: `${c.calledNumber || '-'} (${c.calledTon})` },
    { label: 'Connected Number (0x4C)', value: c.connectedNumber || 'Not signaled' },
    { label: 'Direction & Channel', value: `${c.direction} · ${c.channel}` },
    { label: 'Lifecycle & Duration', value: `${c.callState}${c.durationSec !== null ? ` · ${c.durationSec.toFixed(1)}s` : ''}` },
    { label: 'Disconnect Cause', value: c.causeLabel },
    { label: 'Ciphering State', value: `${c.cipherState} (${c.cipherRisk})` },
    { label: 'Subscriber', value: c.subscriber || '-' },
    { label: 'Raw BCD Hex', value: `CLG: ${c.rawCallingHex || '-'} | CLD: ${c.rawCalledHex || '-'}` },
  ];

  return {
    frame: focusFrame ?? c.frame,
    title: `Voice Call: ${c.callingNumber || 'Unknown'} -> ${c.calledNumber || 'Unknown'}`,
    subtitle: `${c.direction} · ${c.callState}${c.durationSec !== null ? ` · ${c.durationSec.toFixed(1)}s` : ''}`,
    severity: c.cipherRisk,
    relatedFrames: c.relatedFrames.length > 0 ? c.relatedFrames : [c.frame],
    findingSummary: summary,
    textDossier: formatCallAsText(c),
  };
}

export function CallsSmsView({
  report,
  alertsOnly,
  onInspectPacket,
  onInspectVoiceModal,
}: CallsSmsViewProps) {
  const [query, setQuery] = useState('');
  const [directionFilter, setDirectionFilter] = useState<'ALL' | 'MO' | 'MT'>('ALL');
  const [smsCriticalOnly, setSmsCriticalOnly] = useState(false);
  const [smsViewMode, setSmsViewMode] = useState<'feed' | 'text'>('feed');
  const [callViewMode, setCallViewMode] = useState<'gui' | 'table'>('gui');
  const [voiceViewMode, setVoiceViewMode] = useState<'streams' | 'frames'>('streams');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const voiceStreams = report.voiceStreams ?? [];
  const voiceFrames = report.voiceFrames ?? [];
  const voiceFrameTotal = report.voiceFrameTotal ?? 0;
  const tchAssignments = report.tchAssignments ?? [];

  const openStreamWaveform = (vs: VoiceStreamSummary) => {
    if (!onInspectVoiceModal) {
      onInspectPacket(buildVoiceStreamInspectRequest(vs));
      return;
    }
    const matched = voiceFrames.filter(
      (f) =>
        f.arfcn === vs.arfcn &&
        f.timeslot === vs.timeslot &&
        f.subSlot === vs.subSlot &&
        f.direction === vs.direction &&
        f.channelType === vs.channelType
    );
    const framesToInspect = matched.length > 0 ? matched : voiceFrames;
    onInspectVoiceModal({
      stream: vs,
      frames: framesToInspect,
      initialFrame: framesToInspect[0]?.frame ?? vs.firstFrame,
    });
  };

  const openFrameWaveform = (vf: VoiceFrameRecord) => {
    if (!onInspectVoiceModal) {
      onInspectPacket(buildVoiceFrameInspectRequest(vf));
      return;
    }
    const stream =
      voiceStreams.find(
        (vs) =>
          vs.arfcn === vf.arfcn &&
          vs.timeslot === vf.timeslot &&
          vs.subSlot === vf.subSlot &&
          vs.direction === vf.direction &&
          vs.channelType === vf.channelType
      ) ?? null;
    const sameStreamFrames = voiceFrames.filter(
      (f) =>
        f.arfcn === vf.arfcn &&
        f.timeslot === vf.timeslot &&
        f.subSlot === vf.subSlot &&
        f.direction === vf.direction &&
        f.channelType === vf.channelType
    );
    onInspectVoiceModal({
      stream,
      frames: sameStreamFrames.length > 0 ? sameStreamFrames : [vf],
      initialFrame: vf.frame,
    });
  };

  const effectiveCriticalSmsOnly = alertsOnly || smsCriticalOnly;

  const filteredSms = useMemo(() => {
    const q = query.trim().toLowerCase();
    return report.smsMessages.filter((s) => {
      if (effectiveCriticalSmsOnly && !isCriticalSms(s)) return false;
      if (directionFilter === 'MO' && !s.direction.startsWith('MO')) return false;
      if (directionFilter === 'MT' && !s.direction.startsWith('MT')) return false;
      if (!q) return true;
      return (
        s.sender.toLowerCase().includes(q) ||
        s.recipient.toLowerCase().includes(q) ||
        s.smsc.toLowerCase().includes(q) ||
        s.text.toLowerCase().includes(q) ||
        s.subscriber.toLowerCase().includes(q) ||
        s.tpPid.toLowerCase().includes(q) ||
        s.tpDcs.toLowerCase().includes(q) ||
        s.sensitiveFlags.some((f) => f.toLowerCase().includes(q)) ||
        s.frame.includes(q)
      );
    });
  }, [report.smsMessages, effectiveCriticalSmsOnly, directionFilter, query]);

  const filteredCalls = useMemo(() => {
    const q = query.trim().toLowerCase();
    return report.calls.filter((c) => {
      if (alertsOnly && c.cipherRisk === 'OK') return false;
      if (directionFilter === 'MO' && !c.direction.startsWith('MO')) return false;
      if (directionFilter === 'MT' && !c.direction.startsWith('MT')) return false;
      if (!q) return true;
      return (
        c.callingNumber.toLowerCase().includes(q) ||
        c.calledNumber.toLowerCase().includes(q) ||
        c.connectedNumber.toLowerCase().includes(q) ||
        c.msisdn.toLowerCase().includes(q) ||
        c.subscriber.toLowerCase().includes(q) ||
        c.callState.toLowerCase().includes(q) ||
        c.causeLabel.toLowerCase().includes(q) ||
        c.callingPresentation.toLowerCase().includes(q) ||
        c.frame.includes(q)
      );
    });
  }, [report.calls, alertsOnly, directionFilter, query]);

  const stats = useMemo(() => {
    const silentCount = report.smsMessages.filter((s) => s.isSilentType0).length;
    const flashCount = report.smsMessages.filter((s) => s.isFlashClass0).length;
    const sensitiveCount = report.smsMessages.filter((s) => s.hasSensitiveContent).length;
    const exposedSms = report.smsMessages.filter((s) => s.cipherRisk !== 'OK').length;
    const exposedCalls = report.calls.filter((c) => c.cipherRisk !== 'OK').length;
    const completedCalls = report.calls.filter((c) => c.callState === 'Completed').length;
    return {
      silentCount,
      flashCount,
      sensitiveCount,
      exposedSms,
      exposedCalls,
      completedCalls,
    };
  }, [report.smsMessages, report.calls]);

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // Ignore clipboard denials in sandboxed contexts
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            GSM SMS Text Findings & Calling → Called Call Flow
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Reassembled GSM SMS text messages (GSM-7 & UCS-2) and Calling Party to Called Party voice call flows. Click any SMS or call to open the full Wireshark-style packet tree and hex dump.
          </p>
        </div>

        {/* Shared Filter Toolbar */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search number, sender, SMS text..."
              aria-label="Filter calls and SMS"
              className="pl-9 pr-3 py-1.5 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300 w-60"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
            {([
              ['ALL', 'All Dir'],
              ['MO', 'MO Outgoing'],
              ['MT', 'MT Incoming'],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setDirectionFilter(key)}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  directionFilter === key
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

      {/* KPI Strip for SMS & Voice Call Exposure */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Extracted GSM SMS PDUs</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {report.smsMessages.length}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {stats.exposedSms} unencrypted / weak cipher
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">High-Risk SMS Indicators</div>
          <div
            className={`mt-1 text-xl font-semibold font-mono tabular-nums ${
              stats.silentCount + stats.flashCount + stats.sensitiveCount > 0
                ? 'text-red-700 dark:text-red-400'
                : 'text-emerald-700 dark:text-emerald-400'
            }`}
          >
            {stats.silentCount + stats.flashCount + stats.sensitiveCount}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {stats.silentCount} Silent · {stats.flashCount} Flash · {stats.sensitiveCount} OTP/URL
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Voice Call Setups (CC)</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {report.calls.length}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {stats.completedCalls} completed · {stats.exposedCalls} weak/cleartext
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Voice Data Frames (TCH)</div>
          <div
            className={`mt-1 text-xl font-semibold font-mono tabular-nums ${
              voiceFrameTotal > 0
                ? 'text-slate-900 dark:text-slate-100'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            {voiceFrameTotal.toLocaleString()}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {voiceStreams.length} stream(s) · {tchAssignments.length} TCH handoff(s)
          </div>
        </div>
      </div>

      {/* SECTION 1: All Discovered GSM SMS Text Data (Wireshark-style All SMS Text List + Plain-TEXT Report) */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              All Discovered GSM SMS Text Data ({filteredSms.length})
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Every reassembled SMS message displayed in full decoded text (GSM 7-bit & UCS-2 Unicode). Click any row to inspect the complete CP-DATA / RP-DATA / SMS-DELIVER packet tree and hex dump.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {!alertsOnly && (
              <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => setSmsCriticalOnly(false)}
                  className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                    !smsCriticalOnly
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  All SMS
                </button>
                <button
                  type="button"
                  onClick={() => setSmsCriticalOnly(true)}
                  className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                    smsCriticalOnly
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Critical Only
                </button>
              </div>
            )}

            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setSmsViewMode('feed')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  smsViewMode === 'feed'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                All SMS Text List
              </button>
              <button
                type="button"
                onClick={() => setSmsViewMode('text')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  smsViewMode === 'text'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Plain-TEXT Report
              </button>
            </div>

            {filteredSms.length > 0 && (
              <>
                <button
                  type="button"
                  onClick={() =>
                    void handleCopy(
                      'all-sms-text',
                      formatAllSmsAsText(filteredSms, report.metadata.sourceFile)
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                >
                  {copiedId === 'all-sms-text' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      Copied All
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      Copy All TEXT
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const base = report.metadata.sourceFile.replace(/\.[^.]+$/, '');
                    downloadTextFile(
                      formatAllSmsAsText(filteredSms, report.metadata.sourceFile),
                      `${base}_sms_findings.txt`
                    );
                  }}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  Save .txt
                </button>
              </>
            )}
          </div>
        </div>

        {filteredSms.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            {report.smsMessages.length === 0
              ? 'No GSM SMS PDUs captured in this trace.'
              : 'No GSM SMS records match the active filter.'}
          </div>
        ) : smsViewMode === 'feed' ? (
          /* Wireshark-style All SMS Text Data Table (full unwrapped SMS text, zero truncation) */
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Frame</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">SCTS / Time</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Sender / Recipient</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Encoding & Risk</th>
                  <th className="py-2.5 px-4 min-w-[360px]">SMS Text Data</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredSms.map((s, idx) => {
                  const severityLabel = s.isSilentType0
                    ? 'CRITICAL'
                    : s.isFlashClass0
                      ? 'HIGH'
                      : s.cipherRisk;
                  return (
                    <tr
                      key={s.id}
                      onClick={() => onInspectPacket(buildSmsInspectRequest(s, idx))}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
                    >
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300 align-top whitespace-nowrap">
                        <div className="underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4 font-semibold">
                          #{s.frame}
                        </div>
                        {s.relatedFrames && s.relatedFrames.length > 1 && (
                          <div className="text-[11px] text-slate-400 mt-0.5">
                            {s.relatedFrames.length} segs
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-3 font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400 align-top whitespace-nowrap">
                        <div>{s.scts || s.timestamp}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5">{s.direction}</div>
                      </td>
                      <td className="py-3 px-3 font-mono text-xs text-slate-900 dark:text-slate-100 align-top whitespace-nowrap">
                        <div className="font-semibold">{s.sender || s.subscriber || 'Local Handset'}</div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          {s.recipient
                            ? `→ ${s.recipient}`
                            : s.smsc
                              ? `SMSC ${s.smsc}`
                              : s.subscriber || '-'}
                        </div>
                      </td>
                      <td className="py-3 px-3 font-mono text-xs align-top whitespace-nowrap">
                        <div className={severityTextClass(severityLabel)}>
                          {s.isSilentType0
                            ? 'SILENT TYPE 0'
                            : s.isFlashClass0
                              ? 'FLASH CLASS 0'
                              : s.cipherRisk}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          {s.encoding}
                          {s.multipartInfo ? ` · ${s.multipartInfo.split(' (')[0]}` : ''}
                        </div>
                        {s.sensitiveFlags.length > 0 && (
                          <div className="text-[11px] text-red-600 dark:text-red-400 mt-0.5">
                            {s.sensitiveFlags.join(', ')}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 text-slate-900 dark:text-slate-100 align-top">
                        <div className="text-sm leading-relaxed whitespace-pre-wrap break-words font-sans">
                          {s.text || '(empty user data)'}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          /* Structured Plain-TEXT Forensic Dossier View */
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {filteredSms.map((s, idx) => {
              const textBlock = formatSmsAsText(s, idx);
              const severityLabel = s.isSilentType0
                ? 'CRITICAL'
                : s.isFlashClass0
                  ? 'HIGH'
                  : s.cipherRisk;

              return (
                <div
                  key={s.id}
                  onClick={() => onInspectPacket(buildSmsInspectRequest(s, idx))}
                  className="p-5 hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors cursor-pointer space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-500 dark:text-slate-400">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        SMS #{idx + 1}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>Frame #{s.frame}</span>
                      {s.relatedFrames && s.relatedFrames.length > 1 && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span>{s.relatedFrames.length} LAPDm segments</span>
                        </>
                      )}
                      <span aria-hidden="true">·</span>
                      <span>{s.direction}</span>
                      <span aria-hidden="true">·</span>
                      <span className={severityTextClass(severityLabel)}>
                        {s.isSilentType0
                          ? 'SILENT TYPE 0'
                          : s.isFlashClass0
                            ? 'FLASH CLASS 0'
                            : `${s.cipherState} (${s.cipherRisk})`}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleCopy(s.id, textBlock);
                        }}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                      >
                        {copiedId === s.id ? (
                          <>
                            <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" />
                            Copy TEXT
                          </>
                        )}
                      </button>

                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onInspectPacket(buildSmsInspectRequest(s, idx));
                        }}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                      >
                        <FileSearch className="w-3.5 h-3.5" />
                        Full Packet #{s.frame}
                      </button>
                    </div>
                  </div>

                  <pre className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre-wrap break-words">
                    {textBlock}
                  </pre>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* SECTION 2: Voice Call Data — Visual GUI Representation (Calling Party -> Called Party) */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Voice Call Flow — Calling Party to Called Party GUI ({filteredCalls.length})
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Visual 3GPP TS 24.008 call routing showing both Calling Party (0x5C) and Called Party (0x5E) BCD numbers. Click any call diagram or signaling frame to inspect full packet details.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setCallViewMode('gui')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  callViewMode === 'gui'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Visual Flow GUI
              </button>
              <button
                type="button"
                onClick={() => setCallViewMode('table')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  callViewMode === 'table'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Table View
              </button>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
              {filteredCalls.length} call(s)
            </span>
          </div>
        </div>

        {filteredCalls.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            {report.calls.length === 0
              ? 'No voice call setups discovered in this capture.'
              : 'No voice call records match the active filter.'}
          </div>
        ) : callViewMode === 'gui' ? (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {filteredCalls.map((c) => {
              const isRestricted = c.callingPresentation.toLowerCase().includes('restricted');
              const arrowStroke =
                c.cipherRisk === 'CRITICAL'
                  ? 'stroke-red-600 dark:stroke-red-400'
                  : c.cipherRisk === 'WARNING'
                    ? 'stroke-amber-600 dark:stroke-amber-400'
                    : 'stroke-emerald-600 dark:stroke-emerald-400';
              const arrowFill =
                c.cipherRisk === 'CRITICAL'
                  ? 'fill-red-600 dark:fill-red-400'
                  : c.cipherRisk === 'WARNING'
                    ? 'fill-amber-600 dark:fill-amber-400'
                    : 'fill-emerald-600 dark:fill-emerald-400';

              return (
                <div
                  key={c.id}
                  onClick={() => onInspectPacket(buildCallInspectRequest(c))}
                  className="p-5 hover:bg-slate-50/80 dark:hover:bg-slate-800/30 transition-colors cursor-pointer space-y-5"
                >
                  {/* Call Top Summary Line */}
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-500 dark:text-slate-400">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">{c.id}</span>
                      <span aria-hidden="true">·</span>
                      <span>{c.direction}</span>
                      <span aria-hidden="true">·</span>
                      <span>Setup Frame #{c.frame}</span>
                      <span aria-hidden="true">·</span>
                      <span>{c.timestamp}</span>
                    </div>

                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onInspectPacket(buildCallInspectRequest(c));
                      }}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                    >
                      <FileSearch className="w-3.5 h-3.5" />
                      Full Packet #{c.frame}
                    </button>
                  </div>

                  {/* Graphical Calling Party -> Called Party Diagram */}
                  <div className="grid grid-cols-1 lg:grid-cols-12 items-center gap-5 py-2">
                    {/* Left Node: Calling Party */}
                    <div className="lg:col-span-4 p-4 rounded-md bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 space-y-1.5">
                      <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                        <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-300">
                          {c.direction.startsWith('MO') ? (
                            <PhoneOutgoing className="w-3.5 h-3.5 text-slate-500" />
                          ) : (
                            <PhoneIncoming className="w-3.5 h-3.5 text-slate-500" />
                          )}
                          Calling Party (0x5C)
                        </span>
                        <span className="font-mono">Origin</span>
                      </div>
                      <div className="text-lg font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100 break-all">
                        {c.callingNumber || 'Not signaled'}
                      </div>
                      <div className="text-xs font-mono text-slate-500 dark:text-slate-400 space-y-0.5">
                        <div>
                          {c.callingTon || 'Unknown TON'} · {c.callingNpi || '-'}
                        </div>
                        <div>
                          CLIR:{' '}
                          <span
                            className={
                              isRestricted
                                ? 'text-amber-700 dark:text-amber-400 font-semibold'
                                : 'text-slate-700 dark:text-slate-300'
                            }
                          >
                            {c.callingPresentation || 'Default'}
                          </span>
                        </div>
                        {c.subscriber && (
                          <div className="truncate text-slate-600 dark:text-slate-400">
                            Subscriber: {c.subscriber}
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Center Visual Signal Bridge (SVG Arrow + Cipher + Channel) */}
                    <div className="lg:col-span-4 flex flex-col items-center justify-center text-center px-2 space-y-2">
                      <div className="font-mono text-xs">
                        <span className={severityTextClass(c.cipherRisk)}>{c.cipherRisk}</span>
                        <span className="text-slate-400 mx-1.5" aria-hidden="true">·</span>
                        <span className="text-slate-800 dark:text-slate-200">{c.cipherState}</span>
                      </div>

                      <svg
                        viewBox="0 0 260 32"
                        className="w-full max-w-[260px] h-8"
                        role="img"
                        aria-label={`Call route from ${c.callingNumber || 'Unknown'} to ${c.calledNumber || 'Unknown'}`}
                      >
                        <line
                          x1="8"
                          y1="16"
                          x2="240"
                          y2="16"
                          className={arrowStroke}
                          strokeWidth="2"
                          strokeDasharray={c.cipherRisk === 'CRITICAL' ? '6 4' : undefined}
                        />
                        <circle cx="8" cy="16" r="4" className={arrowFill} />
                        <polygon points="240,10 254,16 240,22" className={arrowFill} />
                      </svg>

                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 space-y-0.5">
                        <div>{c.channel}</div>
                        <div className="text-slate-700 dark:text-slate-300">
                          {c.callState}
                          {c.durationSec !== null ? ` · ${c.durationSec.toFixed(1)}s` : ''}
                          {c.causeLabel !== '-' ? ` · Cause ${c.causeLabel}` : ''}
                        </div>
                      </div>
                    </div>

                    {/* Right Node: Called Party */}
                    <div className="lg:col-span-4 p-4 rounded-md bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 space-y-1.5">
                      <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                        <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-300">
                          <PhoneCall className="w-3.5 h-3.5 text-slate-500" />
                          Called Party (0x5E)
                        </span>
                        <span className="font-mono">Destination</span>
                      </div>
                      <div className="text-lg font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100 break-all">
                        {c.calledNumber || 'Not signaled'}
                      </div>
                      <div className="text-xs font-mono text-slate-500 dark:text-slate-400 space-y-0.5">
                        <div>
                          {c.calledTon || 'Unknown TON'} · {c.calledNpi || '-'}
                        </div>
                        <div>
                          Connected (0x4C):{' '}
                          <span className="text-slate-700 dark:text-slate-300">
                            {c.connectedNumber || 'Not signaled'}
                          </span>
                        </div>
                        <div>
                          Outcome:{' '}
                          <span className="text-slate-700 dark:text-slate-300">{c.callState}</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Clickable CC Signaling Progression Ladder */}
                  {c.lifecycleSteps.length > 0 && (
                    <div className="pt-3 border-t border-slate-100 dark:border-slate-800/80 flex flex-wrap items-center gap-2">
                      <span className="text-xs text-slate-500 dark:text-slate-400 mr-1">
                        Signaling Flow:
                      </span>
                      {c.lifecycleSteps.map((step, sIdx) => (
                        <div key={`${step.frame}-${sIdx}`} className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onInspectPacket(buildCallInspectRequest(c, step.frame));
                            }}
                            className="px-2.5 py-1 text-xs font-mono border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 rounded text-slate-700 dark:text-slate-200 hover:border-slate-400 dark:hover:border-slate-500 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 transition-colors"
                            title={`${step.timestamp} · ${step.direction}${step.detail ? ` · ${step.detail}` : ''}`}
                          >
                            #{step.frame} {step.message}
                          </button>
                          {sIdx < c.lifecycleSteps.length - 1 && (
                            <span className="text-slate-400 font-mono text-xs" aria-hidden="true">
                              →
                            </span>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Frame</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Direction</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Calling Party (0x5C)</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Called Party (0x5E)</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Lifecycle & Duration</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Cipher & Risk</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Subscriber</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredCalls.map((c) => (
                  <tr
                    key={c.id}
                    onClick={() => onInspectPacket(buildCallInspectRequest(c))}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4 whitespace-nowrap">
                      #{c.frame}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {c.direction}
                    </td>
                    <td className="py-3 px-3 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {c.callingNumber || '-'}
                    </td>
                    <td className="py-3 px-3 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {c.calledNumber || '-'}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {c.callState}
                      {c.durationSec !== null ? ` · ${c.durationSec.toFixed(1)}s` : ''}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs whitespace-nowrap">
                      <span className={severityTextClass(c.cipherRisk)}>{c.cipherRisk}</span>
                      <span className="text-slate-400 mx-1">·</span>
                      <span className="text-slate-600 dark:text-slate-400">{c.cipherState}</span>
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {c.subscriber || '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* SECTION 3: Voice Traffic Data Frames (TCH/F, TCH/H, VOICE_F, VOICE_H) & RR TCH Assignments */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <AudioWaveform className="w-4 h-4 text-slate-500 dark:text-slate-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Voice Traffic Data Frames — TCH / Speech Scanner ({voiceFrameTotal.toLocaleString()} frames)
              </h3>
            </div>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Scans GSMTAP TCH/F (0x09), TCH/H (0x0A), VOICE_F (0x10), and VOICE_H (0x11) traffic channels for speech codec frames (GSM-FR, GSM-EFR, GSM-HR, AMR-NB) while separating FACCH signaling, plus tracks RR Assignment Command (0x2E) voice channel handoffs.
            </p>
          </div>

          {voiceFrameTotal > 0 && (
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800 shrink-0">
              <button
                type="button"
                onClick={() => setVoiceViewMode('streams')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  voiceViewMode === 'streams'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Streams ({voiceStreams.length})
              </button>
              <button
                type="button"
                onClick={() => setVoiceViewMode('frames')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  voiceViewMode === 'frames'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Frames ({voiceFrames.length}{voiceFrameTotal > voiceFrames.length ? '+' : ''})
              </button>
            </div>
          )}
        </div>

        {voiceFrameTotal === 0 ? (
          <div className="p-6 space-y-4">
            <div className="p-4 rounded-md bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 text-sm text-slate-600 dark:text-slate-300 space-y-1.5">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                No TCH voice traffic frames found in this capture
              </div>
              <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                Scanned all {report.metadata.totalPacketsInFile.toLocaleString()} packet(s) for GSMTAP <span className="font-mono">TCH/F (0x09)</span>, <span className="font-mono">TCH/H (0x0A)</span>, <span className="font-mono">VOICE_F (0x10)</span>, and <span className="font-mono">VOICE_H (0x11)</span> speech payloads. This file contains control-plane signaling channels only (e.g., <span className="font-mono">SDCCH/8</span>, <span className="font-mono">BCCH</span>, <span className="font-mono">CCCH</span>)—no speech audio bursts were recorded.
              </p>
            </div>
          </div>
        ) : voiceViewMode === 'streams' ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 whitespace-nowrap">Stream</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Channel & RF</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Detected Speech Codec</th>
                  <th className="py-2.5 px-3 text-right whitespace-nowrap">Frames & Est. Audio</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Ciphering & Risk</th>
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {voiceStreams.map((vs) => (
                  <tr
                    key={vs.id}
                    onClick={() => openStreamWaveform(vs)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-3 px-4 font-mono text-xs align-top whitespace-nowrap">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">{vs.id}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        #{vs.firstFrame} .. #{vs.lastFrame}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-xs align-top whitespace-nowrap">
                      <div className="text-slate-900 dark:text-slate-100">
                        {vs.channelType} · ARFCN {vs.arfcn} / TS {vs.timeslot}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {vs.direction} · Avg {vs.avgSignalDbm} dBm
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-slate-900 dark:text-slate-100 align-top whitespace-nowrap">
                      <div>{vs.codec}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {vs.totalPayloadBytes.toLocaleString()} bytes total
                      </div>
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-xs align-top whitespace-nowrap">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {vs.frameCount.toLocaleString()} frames
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        ~{vs.estimatedDurationSec.toFixed(2)} s
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-xs align-top whitespace-nowrap">
                      <span className={severityTextClass(vs.cipherRisk)}>{vs.cipherRisk}</span>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {vs.cipherState}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-right align-top whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        {onInspectVoiceModal && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              openStreamWaveform(vs);
                            }}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 rounded hover:bg-slate-800 dark:hover:bg-slate-200 whitespace-nowrap shrink-0 transition-colors"
                          >
                            <AudioWaveform className="w-3.5 h-3.5" />
                            Waveform & Codec
                          </button>
                        )}
                        {vs.isExportableGsmFr && vs.gsmFrHexFrames.length > 0 && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              const base = report.metadata.sourceFile.replace(/\.[^.]+$/, '');
                              downloadRawGsmFr(
                                vs.gsmFrHexFrames,
                                `${base}_${vs.id.toLowerCase()}_arfcn${vs.arfcn}_ts${vs.timeslot}.gsm`
                              );
                            }}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                            title="Export raw GSM 06.10 (.gsm) audio stream"
                          >
                            <Download className="w-3.5 h-3.5" />
                            Export .gsm
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onInspectPacket(buildVoiceStreamInspectRequest(vs));
                          }}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                        >
                          <FileSearch className="w-3.5 h-3.5" />
                          Packet
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="overflow-x-auto max-h-96 overflow-y-auto">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 z-10">
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Frame</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Channel & RF</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Direction</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Codec</th>
                  <th className="py-2.5 px-3 text-right whitespace-nowrap">Bytes</th>
                  <th className="py-2.5 px-4">Voice Payload Hex (Preview)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                {voiceFrames.map((vf) => (
                  <tr
                    key={vf.frame}
                    onClick={() => openFrameWaveform(vf)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-2.5 px-4 text-right tabular-nums text-slate-700 dark:text-slate-300 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4 whitespace-nowrap">
                      #{vf.frame}
                    </td>
                    <td className="py-2.5 px-3 text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {vf.channelType} · ARFCN {vf.arfcn} / TS {vf.timeslot}
                    </td>
                    <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {vf.direction}
                    </td>
                    <td className="py-2.5 px-3 text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {vf.codec}
                    </td>
                    <td className="py-2.5 px-3 text-right tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {vf.payloadBytes} B
                    </td>
                    <td className="py-2.5 px-4 text-slate-500 dark:text-slate-400 truncate max-w-xs">
                      {vf.payloadHex}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Detected RR Assignment Command (0x2E) Traffic Channel Handoffs */}
        {tchAssignments.length > 0 && (
          <div className="border-t border-slate-200 dark:border-slate-800">
            <div className="px-5 py-3 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                RR Assignment Command (0x2E) — Voice Traffic Channel Handoffs ({tchAssignments.length})
              </span>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                Shows where voice traffic was assigned on air
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2 px-4 text-right whitespace-nowrap">Frame</th>
                    <th className="py-2 px-3 whitespace-nowrap">From Signaling Channel</th>
                    <th className="py-2 px-3 whitespace-nowrap">Assigned Voice Channel</th>
                    <th className="py-2 px-3 whitespace-nowrap">RF Allocation</th>
                    <th className="py-2 px-4 whitespace-nowrap">Speech Mode</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                  {tchAssignments.map((ta) => (
                    <tr
                      key={`${ta.frame}-${ta.targetTimeslot}`}
                      onClick={() => onInspectPacket(buildTchAssignmentInspectRequest(ta))}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                    >
                      <td className="py-2.5 px-4 text-right tabular-nums text-slate-700 dark:text-slate-300 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4 whitespace-nowrap">
                        #{ta.frame}
                      </td>
                      <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {ta.sourceChannel}
                      </td>
                      <td className="py-2.5 px-3 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {ta.targetChannelType} · TS {ta.targetTimeslot}
                      </td>
                      <td className="py-2.5 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {ta.hopping
                          ? `Hopping (MAIO ${ta.maio ?? '-'}, HSN ${ta.hsn ?? '-'})`
                          : `ARFCN ${ta.targetArfcn ?? '-'}`}
                      </td>
                      <td className="py-2.5 px-4 text-slate-800 dark:text-slate-200 whitespace-nowrap">
                        {ta.speechMode}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
