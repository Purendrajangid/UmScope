import { useMemo, useState } from 'react';
import {
  AudioWaveform,
  Download,
  FileSearch,
  PhoneCall,
  Radio,
  Search,
} from 'lucide-react';
import { hexToBytes } from '../engine/decoders';
import type {
  ForensicsReport,
  PacketInspectRequest,
  TchAssignmentRecord,
  VoiceFrameRecord,
  VoiceStreamSummary,
} from '../engine/types';
import { analyzeVoiceFramePayload } from '../engine/voiceCodec';
import { buildCallInspectRequest } from './CallsSmsView';
import { severityTextClass } from './OverviewView';
import type { VoiceModalTarget } from './VoiceWaveformModal';

interface VoiceAnalysisViewProps {
  report: ForensicsReport;
  alertsOnly: boolean;
  onInspectPacket: (req: PacketInspectRequest) => void;
  onInspectVoiceModal: (target: VoiceModalTarget) => void;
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

function MiniWaveformSparkline({
  payloadHex,
  codec,
  isEncrypted,
}: {
  payloadHex: string;
  codec: string;
  isEncrypted: boolean;
}) {
  const points = useMemo(() => {
    if (!payloadHex) return '';
    const analysis = analyzeVoiceFramePayload(payloadHex, codec);
    const w = 132;
    const h = 28;
    const mid = h / 2;
    // Downsample 160 samples -> 44 crisp SVG points
    const step = Math.max(1, Math.floor(analysis.waveformSamples.length / 44));
    const pts: string[] = [];
    for (let i = 0; i < analysis.waveformSamples.length; i += step) {
      const x = (i / Math.max(1, analysis.waveformSamples.length - 1)) * w;
      const y = mid - analysis.waveformSamples[i] * (mid - 3);
      pts.push(`${x.toFixed(1)},${y.toFixed(1)}`);
    }
    return pts.join(' ');
  }, [payloadHex, codec]);

  if (!points) return <span className="text-xs font-mono text-slate-400">-</span>;

  return (
    <svg
      viewBox="0 0 132 28"
      className="w-[132px] h-7 block shrink-0"
      aria-hidden="true"
    >
      <line
        x1="0"
        y1="14"
        x2="132"
        y2="14"
        className="stroke-slate-200 dark:stroke-slate-800"
        strokeWidth="1"
      />
      <polyline
        fill="none"
        points={points}
        className={
          isEncrypted
            ? 'stroke-amber-600 dark:stroke-amber-400'
            : 'stroke-sky-600 dark:stroke-sky-400'
        }
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
    </svg>
  );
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

export function VoiceAnalysisView({
  report,
  alertsOnly,
  onInspectPacket,
  onInspectVoiceModal,
}: VoiceAnalysisViewProps) {
  const [query, setQuery] = useState('');
  const [dirFilter, setDirFilter] = useState<'ALL' | 'UL' | 'DL'>('ALL');
  const [rfFilter, setRfFilter] = useState<'ALL' | 'FIXED' | 'HOPPING'>('ALL');
  const [frameListLimit, setFrameListLimit] = useState(50);
  const [assignLimit, setAssignLimit] = useState(50);

  const voiceStreams = report.voiceStreams ?? [];
  const voiceFrames = report.voiceFrames ?? [];
  const voiceFrameTotal = report.voiceFrameTotal ?? 0;
  const tchAssignments = report.tchAssignments ?? [];

  // Map stream ID -> its captured VoiceFrameRecord[]
  const framesByStreamId = useMemo(() => {
    const map = new Map<string, VoiceFrameRecord[]>();
    for (const vs of voiceStreams) {
      const matching = voiceFrames.filter(
        (vf) =>
          vf.arfcn === vs.arfcn &&
          vf.timeslot === vs.timeslot &&
          vf.subSlot === vs.subSlot &&
          vf.direction === vs.direction &&
          vf.channelType === vs.channelType
      );
      map.set(vs.id, matching);
    }
    return map;
  }, [voiceStreams, voiceFrames]);

  const filteredStreams = useMemo(() => {
    const q = query.trim().toLowerCase();
    return voiceStreams.filter((vs) => {
      if (alertsOnly && vs.cipherRisk === 'OK') return false;
      if (dirFilter === 'UL' && !vs.direction.startsWith('Uplink')) return false;
      if (dirFilter === 'DL' && !vs.direction.startsWith('Downlink')) return false;
      if (!q) return true;
      return (
        vs.id.toLowerCase().includes(q) ||
        vs.codec.toLowerCase().includes(q) ||
        vs.channelType.toLowerCase().includes(q) ||
        vs.arfcn.includes(q) ||
        vs.timeslot.includes(q)
      );
    });
  }, [voiceStreams, alertsOnly, dirFilter, query]);

  const filteredFrames = useMemo(() => {
    const q = query.trim().toLowerCase();
    return voiceFrames.filter((vf) => {
      if (alertsOnly && vf.cipherRisk === 'OK') return false;
      if (dirFilter === 'UL' && !vf.direction.startsWith('Uplink')) return false;
      if (dirFilter === 'DL' && !vf.direction.startsWith('Downlink')) return false;
      if (!q) return true;
      return (
        vf.frame.includes(q) ||
        String(vf.gsmFn).includes(q) ||
        vf.codec.toLowerCase().includes(q) ||
        vf.channelType.toLowerCase().includes(q) ||
        vf.arfcn.includes(q) ||
        vf.payloadHex.toLowerCase().includes(q)
      );
    });
  }, [voiceFrames, alertsOnly, dirFilter, query]);

  const filteredAssignments = useMemo(() => {
    const q = query.trim().toLowerCase();
    return tchAssignments.filter((ta) => {
      if (rfFilter === 'FIXED' && ta.hopping) return false;
      if (rfFilter === 'HOPPING' && !ta.hopping) return false;
      if (!q) return true;
      return (
        ta.frame.includes(q) ||
        ta.speechMode.toLowerCase().includes(q) ||
        ta.targetChannelType.toLowerCase().includes(q) ||
        ta.sourceChannel.toLowerCase().includes(q) ||
        String(ta.targetTimeslot).includes(q) ||
        String(ta.targetArfcn ?? '').includes(q)
      );
    });
  }, [tchAssignments, rfFilter, query]);

  const filteredCalls = useMemo(() => {
    const q = query.trim().toLowerCase();
    return report.calls.filter((c) => {
      if (alertsOnly && c.cipherRisk === 'OK') return false;
      if (!q) return true;
      return (
        c.callingNumber.toLowerCase().includes(q) ||
        c.calledNumber.toLowerCase().includes(q) ||
        c.subscriber.toLowerCase().includes(q) ||
        c.channel.toLowerCase().includes(q) ||
        c.frame.includes(q)
      );
    });
  }, [report.calls, alertsOnly, query]);

  // Analytics: Codec Distribution + TDMA Timeslot Occupancy (TS 0..7) + Hopping ratio
  const analytics = useMemo(() => {
    const totalEstAudioSec = voiceStreams.reduce((sum, s) => sum + s.estimatedDurationSec, 0);
    const cleartextStreams = voiceStreams.filter((s) => s.cipherRisk === 'CRITICAL').length;
    const hoppingCount = tchAssignments.filter((a) => a.hopping).length;
    const fixedCount = tchAssignments.length - hoppingCount;

    // Codec counts from TCH voice streams (weighted by frames) OR RR Assignment Command handoffs
    const codecMap = new Map<string, number>();
    if (voiceFrameTotal > 0) {
      for (const s of voiceStreams) {
        codecMap.set(s.codec, (codecMap.get(s.codec) ?? 0) + s.frameCount);
      }
    } else {
      for (const ta of tchAssignments) {
        codecMap.set(ta.speechMode, (codecMap.get(ta.speechMode) ?? 0) + 1);
      }
    }
    const codecBreakdown = Array.from(codecMap.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count);
    const codecTotal = codecBreakdown.reduce((sum, c) => sum + c.count, 0);

    // TDMA TS 0..7 usage: voice frames captured vs TCH handoff assignments
    const tsSlots = Array.from({ length: 8 }, (_, ts) => {
      const voiceCount = voiceStreams
        .filter((s) => Number(s.timeslot) === ts)
        .reduce((sum, s) => sum + s.frameCount, 0);
      const assignCount = tchAssignments.filter((a) => a.targetTimeslot === ts).length;
      const callSigCount = report.calls.filter((c) => c.channel.includes(`TS:${ts}/`)).length;
      return { ts, voiceCount, assignCount, callSigCount };
    });

    const maxTsActivity = Math.max(
      1,
      ...tsSlots.map((s) => s.voiceCount + s.assignCount + s.callSigCount)
    );

    return {
      totalEstAudioSec,
      cleartextStreams,
      hoppingCount,
      fixedCount,
      codecBreakdown,
      codecTotal,
      dominantCodec: codecBreakdown[0]?.name ?? 'None detected',
      tsSlots,
      maxTsActivity,
    };
  }, [voiceStreams, voiceFrameTotal, tchAssignments, report.calls]);

  const openStreamModal = (vs: VoiceStreamSummary) => {
    const streamFrames = framesByStreamId.get(vs.id) ?? [];
    if (streamFrames.length === 0) return;
    onInspectVoiceModal({
      stream: vs,
      frames: streamFrames,
      initialFrame: streamFrames[0].frame,
    });
  };

  const openFrameModal = (vf: VoiceFrameRecord) => {
    const parentStream =
      voiceStreams.find(
        (vs) =>
          vs.arfcn === vf.arfcn &&
          vs.timeslot === vf.timeslot &&
          vs.subSlot === vf.subSlot &&
          vs.direction === vf.direction &&
          vs.channelType === vf.channelType
      ) ?? null;
    const siblingFrames = parentStream
      ? framesByStreamId.get(parentStream.id) ?? [vf]
      : [vf];
    onInspectVoiceModal({
      stream: parentStream,
      frames: siblingFrames,
      initialFrame: vf.frame,
    });
  };

  return (
    <div className="space-y-8">
      {/* Header & Filter Bar */}
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Voice Call & TCH Speech Frame Analysis
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Deep inspection of GSM TCH/F, TCH/H, VOICE_F, and VOICE_H speech frames, codec waveforms (GSM-FR, GSM-EFR, GSM-HR, AMR-NB), TDMA timeslot occupancy, and RR Assignment Command voice handoffs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search ARFCN, codec, frame, number..."
              aria-label="Filter voice call analysis"
              className="pl-9 pr-3 py-1.5 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300 w-64"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
            {([
              ['ALL', 'All Dir'],
              ['DL', 'Downlink'],
              ['UL', 'Uplink'],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setDirFilter(key)}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  dirFilter === key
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

      {/* 4-Metric Voice KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Captured TCH Voice Frames</div>
          <div
            className={`mt-1 text-xl font-semibold font-mono tabular-nums ${
              analytics.cleartextStreams > 0
                ? 'text-red-700 dark:text-red-400'
                : 'text-slate-900 dark:text-slate-100'
            }`}
          >
            {voiceFrameTotal.toLocaleString()}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {voiceStreams.length} stream(s) · ~{analytics.totalEstAudioSec.toFixed(2)}s audio
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">TCH Channel Handoffs (0x2E)</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {tchAssignments.length.toLocaleString()}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {analytics.fixedCount} fixed ARFCN · {analytics.hoppingCount} hopping
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Voice Call Setups (CC)</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {report.calls.length.toLocaleString()}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {report.calls.filter((c) => c.cipherRisk !== 'OK').length} weak / unencrypted
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Primary Speech Codec</div>
          <div
            className="mt-1 text-sm font-semibold font-mono text-slate-900 dark:text-slate-100 truncate"
            title={analytics.dominantCodec}
          >
            {analytics.dominantCodec}
          </div>
          <div className="mt-1 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {analytics.codecBreakdown.length} codec mode(s) observed
          </div>
        </div>
      </div>

      {/* SECTION 1: Discovered TCH Voice Streams & Waveform Launcher */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <AudioWaveform className="w-4 h-4 text-slate-500 dark:text-slate-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Discovered Voice Traffic Streams ({filteredStreams.length})
              </h3>
            </div>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Click any stream or press Waveform & Codec to launch the 20 ms oscilloscope, GSM 06.10 RPE-LTP / EFR / AMR bitstream decoder, byte map, and browser audio preview.
            </p>
          </div>
        </div>

        {filteredStreams.length === 0 ? (
          <div className="p-6">
            <div className="p-4 rounded-md bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 space-y-2">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {voiceFrameTotal === 0
                  ? 'No raw TCH speech frames recorded in this capture'
                  : 'No voice streams match the active filter'}
              </div>
              <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                {voiceFrameTotal === 0 ? (
                  <>
                    All {report.metadata.totalPacketsInFile.toLocaleString()} packets in{' '}
                    <span className="font-mono">{report.metadata.sourceFile}</span> were scanned for GSMTAP{' '}
                    <span className="font-mono">TCH/F (0x09)</span>, <span className="font-mono">TCH/H (0x0A)</span>,{' '}
                    <span className="font-mono">VOICE_F (0x10)</span>, and <span className="font-mono">VOICE_H (0x11)</span> speech bursts.
                    {tchAssignments.length > 0
                      ? ` Although no speech bursts were logged, ${tchAssignments.length} RR Assignment Command (0x2E) handoffs below reveal the exact TCH timeslots, ARFCN/hopping parameters, and speech codecs assigned by the tower.`
                      : ' Upload a TCH-enabled GSMTAP capture or load the Rogue BTS lab sample to inspect live GSM-FR waveforms and codec bitstreams.'}
                  </>
                ) : (
                  'Clear the search or direction filter to view all discovered voice streams.'
                )}
              </p>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 whitespace-nowrap">Stream</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Channel & RF</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Waveform Preview</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Speech Codec</th>
                  <th className="py-2.5 px-3 text-right whitespace-nowrap">Frames / Duration</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Cipher Risk</th>
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredStreams.map((vs) => {
                  const firstCapturedFrame = framesByStreamId.get(vs.id)?.[0];
                  return (
                    <tr
                      key={vs.id}
                      onClick={() => openStreamModal(vs)}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
                    >
                      <td className="py-3 px-4 font-mono text-xs align-middle whitespace-nowrap">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">{vs.id}</div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          #{vs.firstFrame} .. #{vs.lastFrame}
                        </div>
                      </td>
                      <td className="py-3 px-3 font-mono text-xs align-middle whitespace-nowrap">
                        <div className="text-slate-900 dark:text-slate-100">
                          {vs.channelType} · ARFCN {vs.arfcn} / TS {vs.timeslot}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          {vs.direction} · Avg {vs.avgSignalDbm} dBm
                        </div>
                      </td>
                      <td className="py-3 px-3 align-middle">
                        <MiniWaveformSparkline
                          payloadHex={firstCapturedFrame?.payloadHex ?? ''}
                          codec={vs.codec}
                          isEncrypted={firstCapturedFrame?.isEncrypted ?? false}
                        />
                      </td>
                      <td className="py-3 px-3 font-mono text-xs align-middle whitespace-nowrap">
                        <div className="text-slate-900 dark:text-slate-100">{vs.codec}</div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          {vs.totalPayloadBytes.toLocaleString()} bytes
                        </div>
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums text-xs align-middle whitespace-nowrap">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          {vs.frameCount.toLocaleString()}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          ~{vs.estimatedDurationSec.toFixed(2)} s
                        </div>
                      </td>
                      <td className="py-3 px-3 font-mono text-xs align-middle whitespace-nowrap">
                        <span className={severityTextClass(vs.cipherRisk)}>{vs.cipherRisk}</span>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          {vs.cipherState}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right align-middle whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              openStreamModal(vs);
                            }}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 rounded hover:bg-slate-800 dark:hover:bg-slate-200 whitespace-nowrap shrink-0"
                          >
                            <AudioWaveform className="w-3.5 h-3.5" />
                            Waveform & Codec
                          </button>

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
                              className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                              title="Export raw GSM 06.10 (.gsm) audio"
                            >
                              <Download className="w-3.5 h-3.5" />
                              .gsm
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* SECTION 2: Voice Codec Mix & TDMA Timeslot Allocation (TS 0..7) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Codec Distribution Panel */}
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Speech Codec Breakdown
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {voiceFrameTotal > 0
                  ? 'Measured across captured TCH voice frames'
                  : 'Derived from RR Assignment Command (0x2E) speech modes'}
              </p>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {analytics.codecTotal.toLocaleString()} total
            </span>
          </div>

          {analytics.codecBreakdown.length === 0 ? (
            <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">
              No voice codecs or TCH speech assignments observed in this capture.
            </div>
          ) : (
            <div className="space-y-3">
              {analytics.codecBreakdown.map((item) => {
                const pct =
                  analytics.codecTotal > 0 ? Math.round((item.count / analytics.codecTotal) * 100) : 0;
                return (
                  <div key={item.name} className="space-y-1">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-slate-800 dark:text-slate-200 truncate pr-2">
                        {item.name}
                      </span>
                      <span className="tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {item.count.toLocaleString()} ({pct}%)
                      </span>
                    </div>
                    <div className="h-2 bg-slate-100 dark:bg-slate-800 rounded-xs overflow-hidden">
                      <div
                        className="h-full bg-slate-800 dark:bg-slate-200"
                        style={{ width: `${Math.max(2, pct)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* TDMA Timeslot Occupancy (TS 0..7) */}
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                TDMA Timeslot Voice Map (TS 0 – TS 7)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Shows which GSM timeslots carried TCH voice frames vs. received voice handoffs or call signaling.
              </p>
            </div>
            <Radio className="w-4 h-4 text-slate-400 shrink-0" />
          </div>

          <div className="grid grid-cols-4 sm:grid-cols-8 gap-2">
            {analytics.tsSlots.map((slot) => {
              const total = slot.voiceCount + slot.assignCount + slot.callSigCount;
              const barPct = total > 0 ? Math.max(12, Math.round((total / analytics.maxTsActivity) * 100)) : 0;
              const barColor =
                slot.voiceCount > 0
                  ? 'bg-sky-600 dark:bg-sky-400'
                  : slot.assignCount > 0
                    ? 'bg-slate-800 dark:bg-slate-200'
                    : 'bg-slate-400 dark:bg-slate-600';
              return (
                <div
                  key={slot.ts}
                  className="p-2.5 border border-slate-200 dark:border-slate-800 rounded bg-slate-50/70 dark:bg-slate-950/60 flex flex-col items-center justify-between space-y-2"
                  title={`TS ${slot.ts}: ${slot.voiceCount} voice frames · ${slot.assignCount} TCH handoffs · ${slot.callSigCount} CC setups`}
                >
                  <div className="text-[11px] font-mono font-semibold text-slate-700 dark:text-slate-300">
                    TS {slot.ts}
                  </div>
                  <div className="w-full h-14 flex items-end justify-center">
                    {barPct > 0 ? (
                      <div className={`w-5 rounded-xs ${barColor}`} style={{ height: `${barPct}%` }} />
                    ) : (
                      <div className="w-5 h-0.5 bg-slate-200 dark:bg-slate-800" />
                    )}
                  </div>
                  <div className="text-[10px] font-mono tabular-nums text-slate-500 dark:text-slate-400 text-center leading-tight">
                    {slot.voiceCount > 0
                      ? `${slot.voiceCount} vf`
                      : slot.assignCount > 0
                        ? `${slot.assignCount} tch`
                        : slot.callSigCount > 0
                          ? `${slot.callSigCount} cc`
                          : 'idle'}
                  </div>
                </div>
              );
            })}
          </div>
          <div className="flex flex-wrap items-center gap-4 text-[11px] font-mono text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 bg-sky-600 dark:bg-sky-400 inline-block rounded-xs" />
              vf = TCH Voice Frames
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 bg-slate-800 dark:bg-slate-200 inline-block rounded-xs" />
              tch = RR Assignment Target
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 bg-slate-400 dark:bg-slate-600 inline-block rounded-xs" />
              cc = Call Setup Signaling
            </span>
          </div>
        </section>
      </div>

      {/* SECTION 3: Individual Voice Call Frames (when captured) */}
      {filteredFrames.length > 0 && (
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Individual Discovered Voice Frames ({filteredFrames.length.toLocaleString()})
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Click any 20 ms voice frame to open the Waveform & Codec Bitstream Modal at that exact frame.
              </p>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Frame</th>
                  <th className="py-2.5 px-3 text-right whitespace-nowrap">GSM FN</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Channel & RF</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Direction</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Codec</th>
                  <th className="py-2.5 px-3 text-right whitespace-nowrap">Size</th>
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                {filteredFrames.slice(0, frameListLimit).map((vf) => (
                  <tr
                    key={vf.frame}
                    onClick={() => openFrameModal(vf)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-2.5 px-4 text-right tabular-nums text-slate-900 dark:text-slate-100 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4 whitespace-nowrap">
                      #{vf.frame}
                    </td>
                    <td className="py-2.5 px-3 text-right tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {vf.gsmFn}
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
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          openFrameModal(vf);
                        }}
                        className="inline-flex items-center gap-1 px-2 py-1 text-xs font-sans font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                      >
                        <AudioWaveform className="w-3 h-3" />
                        Waveform
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {filteredFrames.length > frameListLimit && (
            <div className="p-3 border-t border-slate-200 dark:border-slate-800 text-center">
              <button
                type="button"
                onClick={() => setFrameListLimit((n) => n + 100)}
                className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                Show more frames ({filteredFrames.length - frameListLimit} remaining)
              </button>
            </div>
          )}
        </section>
      )}

      {/* SECTION 4: RR Assignment Command (0x2E) Voice Traffic Channel Handoffs */}
      {tchAssignments.length > 0 && (
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                RR Assignment Command (0x2E) — Voice Channel Handoffs ({filteredAssignments.length.toLocaleString()})
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Exact radio channel, timeslot, frequency-hopping configuration, and speech codec assigned to each voice call. Click any handoff to view its full packet dissection.
              </p>
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800 shrink-0">
              {([
                ['ALL', 'All RF'],
                ['FIXED', `Fixed (${analytics.fixedCount})`],
                ['HOPPING', `Hopping (${analytics.hoppingCount})`],
              ] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setRfFilter(key)}
                  className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                    rfFilter === key
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Frame</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">From Signaling Channel</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Assigned Voice Channel</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">RF Allocation</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Speech Mode</th>
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Packet</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                {filteredAssignments.slice(0, assignLimit).map((ta) => (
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
                    <td className="py-2.5 px-3 text-slate-800 dark:text-slate-200 whitespace-nowrap">
                      {ta.speechMode}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onInspectPacket(buildTchAssignmentInspectRequest(ta));
                        }}
                        className="inline-flex items-center gap-1 px-2 py-1 text-xs font-sans font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                      >
                        <FileSearch className="w-3 h-3" />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {filteredAssignments.length > assignLimit && (
            <div className="p-3 border-t border-slate-200 dark:border-slate-800 text-center">
              <button
                type="button"
                onClick={() => setAssignLimit((n) => n + 100)}
                className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                Show more handoffs ({filteredAssignments.length - assignLimit} remaining)
              </button>
            </div>
          )}
        </section>
      )}

      {/* SECTION 5: Correlated Voice Call Setups (CC Setup Calling -> Called) */}
      {filteredCalls.length > 0 && (
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <PhoneCall className="w-4 h-4 text-slate-500 dark:text-slate-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Correlated Voice Call Setups ({filteredCalls.length})
              </h3>
            </div>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
              Calling Party (0x5C) → Called Party (0x5E)
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Frame</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Direction</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Calling Party (0x5C)</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Called Party (0x5E)</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Channel</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">State & Cipher</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                {filteredCalls.map((c) => (
                  <tr
                    key={c.id}
                    onClick={() => onInspectPacket(buildCallInspectRequest(c))}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-2.5 px-4 text-right tabular-nums text-slate-700 dark:text-slate-300 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4 whitespace-nowrap">
                      #{c.frame}
                    </td>
                    <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {c.direction}
                    </td>
                    <td className="py-2.5 px-3 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {c.callingNumber || '-'}
                    </td>
                    <td className="py-2.5 px-3 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {c.calledNumber || '-'}
                    </td>
                    <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {c.channel}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      <span className={severityTextClass(c.cipherRisk)}>{c.cipherRisk}</span>
                      <span className="text-slate-400 mx-1">·</span>
                      <span className="text-slate-700 dark:text-slate-300">
                        {c.callState}
                        {c.durationSec !== null ? ` (${c.durationSec.toFixed(1)}s)` : ''}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
