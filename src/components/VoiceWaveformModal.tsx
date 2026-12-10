import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AudioWaveform,
  ChevronLeft,
  ChevronRight,
  Download,
  FileSearch,
  Play,
  Square,
  X,
} from 'lucide-react';
import { hexToBytes } from '../engine/decoders';
import { formatHexAsciiDump } from '../engine/textFormatters';
import type {
  PacketInspectRequest,
  VoiceFrameRecord,
  VoiceStreamSummary,
} from '../engine/types';
import { analyzeVoiceFramePayload, buildStreamEnergySeries } from '../engine/voiceCodec';
import { severityTextClass } from './OverviewView';

export interface VoiceModalTarget {
  stream: VoiceStreamSummary | null;
  frames: VoiceFrameRecord[];
  initialFrame: string;
}

interface VoiceWaveformModalProps {
  target: VoiceModalTarget | null;
  sourceFile: string;
  onClose: () => void;
  onInspectPacket: (req: PacketInspectRequest) => void;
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

const SEGMENT_TONE_CLASSES: Record<string, string> = {
  magic: 'bg-red-50 dark:bg-red-950/50 border-red-300 dark:border-red-800 text-red-800 dark:text-red-300',
  header: 'bg-amber-50 dark:bg-amber-950/50 border-amber-300 dark:border-amber-800 text-amber-800 dark:text-amber-300',
  sf1: 'bg-sky-50 dark:bg-sky-950/50 border-sky-300 dark:border-sky-800 text-sky-800 dark:text-sky-300',
  sf2: 'bg-indigo-50 dark:bg-indigo-950/50 border-indigo-300 dark:border-indigo-800 text-indigo-800 dark:text-indigo-300',
  sf3: 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-300 dark:border-emerald-800 text-emerald-800 dark:text-emerald-300',
  sf4: 'bg-violet-50 dark:bg-violet-950/50 border-violet-300 dark:border-violet-800 text-violet-800 dark:text-violet-300',
  payload: 'bg-slate-100 dark:bg-slate-800/80 border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200',
};

export function VoiceWaveformModal({
  target,
  sourceFile,
  onClose,
  onInspectPacket,
}: VoiceWaveformModalProps) {
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [activeTab, setActiveTab] = useState<'codec' | 'bytemap' | 'frames'>('codec');
  const [isPlaying, setIsPlaying] = useState(false);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const audioSrcRef = useRef<AudioBufferSourceNode | null>(null);

  const stopAudio = () => {
    try {
      audioSrcRef.current?.stop();
    } catch {
      // Already stopped
    }
    audioSrcRef.current = null;
    if (audioCtxRef.current) {
      void audioCtxRef.current.close();
      audioCtxRef.current = null;
    }
    setIsPlaying(false);
  };

  useEffect(() => {
    if (!target) return;
    const idx = Math.max(
      0,
      target.frames.findIndex((f) => f.frame === target.initialFrame)
    );
    setSelectedIdx(idx);
    setActiveTab('codec');
    return () => {
      stopAudio();
    };
  }, [target]);

  useEffect(() => {
    if (!target) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
      if (e.key === 'ArrowRight') {
        setSelectedIdx((i) => Math.min(target.frames.length - 1, i + 1));
      }
      if (e.key === 'ArrowLeft') {
        setSelectedIdx((i) => Math.max(0, i - 1));
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [target, onClose]);

  const activeFrame = target && target.frames.length > 0
    ? target.frames[Math.min(selectedIdx, target.frames.length - 1)]
    : null;

  const analysis = useMemo(() => {
    if (!activeFrame) return null;
    return analyzeVoiceFramePayload(activeFrame.payloadHex, activeFrame.codec);
  }, [activeFrame]);

  const streamEnergySeries = useMemo(() => {
    if (!target) return [];
    return buildStreamEnergySeries(target.frames.slice(0, 120));
  }, [target]);

  const activeBytes = useMemo(() => {
    if (!activeFrame) return new Uint8Array(0);
    return hexToBytes(activeFrame.payloadHex);
  }, [activeFrame]);

  const hexDump = useMemo(() => {
    if (!activeFrame) return '';
    return formatHexAsciiDump(activeFrame.payloadHex);
  }, [activeFrame]);

  if (!target || !activeFrame || !analysis) return null;

  const handleTogglePlayPreview = () => {
    if (isPlaying) {
      stopAudio();
      return;
    }
    try {
      const AudioCtor =
        window.AudioContext ||
        (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      const ctx = new AudioCtor();
      audioCtxRef.current = ctx;

      // Concatenate decoded 20ms speech excitation waveforms across up to 120 frames (8 kHz)
      const framesToSynth = target.frames.slice(0, 120);
      const totalSamples = framesToSynth.length * 160;
      const buffer = ctx.createBuffer(1, Math.max(160, totalSamples), 8000);
      const chan = buffer.getChannelData(0);
      let cursor = 0;
      for (const f of framesToSynth) {
        const dec = analyzeVoiceFramePayload(f.payloadHex, f.codec);
        for (let i = 0; i < dec.waveformSamples.length && cursor < chan.length; i++) {
          chan[cursor++] = dec.waveformSamples[i] * 0.35;
        }
      }

      const src = ctx.createBufferSource();
      src.buffer = buffer;
      src.connect(ctx.destination);
      src.onended = () => {
        setIsPlaying(false);
        audioSrcRef.current = null;
      };
      audioSrcRef.current = src;
      src.start();
      setIsPlaying(true);
    } catch {
      setIsPlaying(false);
    }
  };

  // Build SVG polyline points for the zoomed 20ms frame waveform (160 samples)
  const waveWidth = 640;
  const waveHeight = 128;
  const midY = waveHeight / 2;
  const wavePoints = analysis.waveformSamples
    .map((sample, i) => {
      const x = (i / Math.max(1, analysis.waveformSamples.length - 1)) * waveWidth;
      const y = midY - sample * (midY - 12);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  const streamLabel = target.stream ? target.stream.id : `Frame #${activeFrame.frame}`;
  const exportableFr = target.stream?.isExportableGsmFr && target.stream.gsmFrHexFrames.length > 0;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 sm:p-6"
      role="dialog"
      aria-modal="true"
      aria-label={`Voice waveform and codec inspector for ${streamLabel}`}
    >
      {/* Backdrop */}
      <button
        type="button"
        aria-label="Close voice waveform modal"
        onClick={onClose}
        className="fixed inset-0 bg-slate-950/55 backdrop-blur-[1px] cursor-default"
      />

      {/* Modal Container */}
      <div className="relative z-10 w-full max-w-5xl max-h-[90vh] bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg shadow-2xl flex flex-col overflow-hidden">
        {/* Top Modal Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-start justify-between gap-4 shrink-0">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-500 dark:text-slate-400">
              <AudioWaveform className="w-3.5 h-3.5 text-slate-700 dark:text-slate-300 shrink-0" />
              <span className="font-semibold text-slate-900 dark:text-slate-100">{streamLabel}</span>
              <span aria-hidden="true">·</span>
              <span>{activeFrame.channelType}</span>
              <span aria-hidden="true">·</span>
              <span>
                ARFCN {activeFrame.arfcn} / TS {activeFrame.timeslot}
              </span>
              <span aria-hidden="true">·</span>
              <span className={severityTextClass(activeFrame.cipherRisk)}>
                {activeFrame.cipherRisk}
              </span>
            </div>
            <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">
              Waveform & Codec Bitstream Inspector — {activeFrame.codec}
            </h2>
            <p className="mt-0.5 text-xs font-mono text-slate-500 dark:text-slate-400">
              Frame #{activeFrame.frame} · GSM FN {activeFrame.gsmFn} · {activeFrame.direction} ·{' '}
              {activeFrame.payloadBytes} bytes · {activeFrame.signalDbm} dBm / SNR {activeFrame.snrDb} dB
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {!activeFrame.isEncrypted && (
              <button
                type="button"
                onClick={handleTogglePlayPreview}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 rounded hover:bg-slate-800 dark:hover:bg-slate-200 whitespace-nowrap shrink-0"
                title="Audition synthesized 8 kHz RPE/excitation preview in browser"
              >
                {isPlaying ? (
                  <>
                    <Square className="w-3.5 h-3.5" />
                    Stop Preview
                  </>
                ) : (
                  <>
                    <Play className="w-3.5 h-3.5" />
                    Audition ({(target.frames.length * 0.02).toFixed(2)}s)
                  </>
                )}
              </button>
            )}

            {exportableFr && target.stream && (
              <button
                type="button"
                onClick={() => {
                  const base = sourceFile.replace(/\.[^.]+$/, '');
                  downloadRawGsmFr(
                    target.stream!.gsmFrHexFrames,
                    `${base}_${target.stream!.id.toLowerCase()}_arfcn${target.stream!.arfcn}_ts${target.stream!.timeslot}.gsm`
                  );
                }}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                Export .gsm
              </button>
            )}

            <button
              type="button"
              onClick={() =>
                onInspectPacket({
                  frame: activeFrame.frame,
                  title: `Voice Data Frame #${activeFrame.frame} (${activeFrame.codec})`,
                  subtitle: `${activeFrame.channelType} · ARFCN ${activeFrame.arfcn} / TS ${activeFrame.timeslot}`,
                  severity: activeFrame.cipherRisk,
                  relatedFrames: target.frames.slice(0, 25).map((f) => f.frame),
                })
              }
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <FileSearch className="w-3.5 h-3.5" />
              Full Packet #{activeFrame.frame}
            </button>

            <button
              type="button"
              onClick={onClose}
              aria-label="Close modal"
              className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {/* Interactive Oscilloscope & Frame Scrubber */}
          <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50/70 dark:bg-slate-950/70 p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  20 ms Speech Frame Waveform (8 kHz · 160 Samples)
                </div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  {analysis.codecFamily === 'GSM-FR'
                    ? 'Reconstructed from decoded GSM 06.10 RPE-LTP pulses (xMc), block gain (xmaxc), and pitch lag (Nc)'
                    : 'Envelope waveform derived from captured TCH speech payload octets'}
                </div>
              </div>

              <div className="flex items-center gap-1.5 font-mono text-xs">
                <button
                  type="button"
                  disabled={selectedIdx <= 0}
                  onClick={() => setSelectedIdx((i) => Math.max(0, i - 1))}
                  className="p-1.5 border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40"
                  aria-label="Previous voice frame"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <span className="px-2 tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                  Frame {selectedIdx + 1} / {target.frames.length} (#{activeFrame.frame})
                </span>
                <button
                  type="button"
                  disabled={selectedIdx >= target.frames.length - 1}
                  onClick={() => setSelectedIdx((i) => Math.min(target.frames.length - 1, i + 1))}
                  className="p-1.5 border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40"
                  aria-label="Next voice frame"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            {/* Zoomed 20ms SVG Oscilloscope */}
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-3">
              <svg
                viewBox={`0 0 ${waveWidth} ${waveHeight}`}
                className="w-full h-32 block"
                role="img"
                aria-label={`20ms waveform for frame ${activeFrame.frame}`}
              >
                {/* 4 Subframe 5ms gridlines */}
                {[0.25, 0.5, 0.75].map((ratio) => (
                  <line
                    key={ratio}
                    x1={waveWidth * ratio}
                    y1="0"
                    x2={waveWidth * ratio}
                    y2={waveHeight}
                    className="stroke-slate-200 dark:stroke-slate-800"
                    strokeDasharray="3 3"
                    strokeWidth="1"
                  />
                ))}
                {/* Zero baseline */}
                <line
                  x1="0"
                  y1={midY}
                  x2={waveWidth}
                  y2={midY}
                  className="stroke-slate-300 dark:stroke-slate-700"
                  strokeWidth="1"
                />
                {/* Waveform curve */}
                <polyline
                  fill="none"
                  points={wavePoints}
                  className={
                    activeFrame.isEncrypted
                      ? 'stroke-amber-600 dark:stroke-amber-400'
                      : 'stroke-sky-600 dark:stroke-sky-400'
                  }
                  strokeWidth="1.75"
                  strokeLinejoin="round"
                />
              </svg>
              <div className="mt-1.5 grid grid-cols-4 text-[11px] font-mono text-slate-400 dark:text-slate-500 text-center">
                <span>SF1 (0–5 ms)</span>
                <span>SF2 (5–10 ms)</span>
                <span>SF3 (10–15 ms)</span>
                <span>SF4 (15–20 ms)</span>
              </div>
            </div>

            {/* Stream-Level 20ms Frame Energy Scrubber */}
            {streamEnergySeries.length > 1 && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  <span>Stream Frame Energy Timeline ({streamEnergySeries.length} frames — click any bar to inspect)</span>
                  <span>
                    RMS {analysis.estimatedRms.toFixed(3)} · Entropy {analysis.shannonEntropy.toFixed(2)} b/B
                  </span>
                </div>
                <div className="h-12 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md px-2 py-1.5 flex items-end gap-0.5 overflow-x-auto">
                  {streamEnergySeries.map((pt, idx) => {
                    const selected = idx === selectedIdx;
                    const heightPct = Math.max(14, Math.min(100, Math.round(pt.rms * 140)));
                    return (
                      <button
                        key={`${pt.frame}-${idx}`}
                        type="button"
                        onClick={() => setSelectedIdx(idx)}
                        title={`Frame #${pt.frame} (FN ${pt.gsmFn}) · RMS ${pt.rms.toFixed(3)} · Entropy ${pt.entropy.toFixed(2)} b/B`}
                        className={`flex-1 min-w-[6px] max-w-[20px] rounded-xs transition-colors ${
                          selected
                            ? 'bg-slate-900 dark:bg-slate-100'
                            : 'bg-sky-500/60 dark:bg-sky-500/50 hover:bg-sky-600 dark:hover:bg-sky-400'
                        }`}
                        style={{ height: `${heightPct}%` }}
                      />
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* Bitstream & Acoustic Telemetry Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 bg-white dark:bg-slate-900">
            <div className="p-3.5">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Codec Family</div>
              <div className="mt-0.5 text-sm font-semibold font-mono text-slate-900 dark:text-slate-100">
                {analysis.codecFamily}
              </div>
              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Magic {analysis.magicHex}
              </div>
            </div>
            <div className="p-3.5">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Shannon Entropy</div>
              <div className="mt-0.5 text-sm font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {analysis.shannonEntropy.toFixed(2)} bits/B
              </div>
              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                {analysis.entropyVerdict}
              </div>
            </div>
            <div className="p-3.5">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Bit Balance / RMS</div>
              <div className="mt-0.5 text-sm font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {(analysis.oneBitRatio * 100).toFixed(1)}% ones
              </div>
              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                RMS {analysis.estimatedRms.toFixed(3)} · {analysis.bitLength} bits
              </div>
            </div>
            <div className="p-3.5">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">RF Link Quality</div>
              <div className="mt-0.5 text-sm font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {activeFrame.signalDbm} dBm
              </div>
              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                SNR {activeFrame.snrDb} dB · FN {activeFrame.gsmFn}
              </div>
            </div>
          </div>

          {/* Sub-Tabs inside Modal */}
          <div className="space-y-4">
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800 w-fit">
              {([
                ['codec', 'Codec Parameters'],
                ['bytemap', 'Bit & Byte Map'],
                ['frames', `Stream Frames (${target.frames.length})`],
              ] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setActiveTab(key)}
                  className={`px-3 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                    activeTab === key
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {activeTab === 'codec' && (
              <div className="space-y-5">
                {/* Codec Header Fields */}
                <div className="border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {analysis.codecFields.map((cf) => (
                    <div
                      key={cf.name}
                      className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1.5"
                    >
                      <span className="text-slate-500 dark:text-slate-400 sm:w-56 shrink-0">
                        {cf.name}
                      </span>
                      <span className="flex-1 font-mono text-slate-900 dark:text-slate-100 break-words">
                        {cf.value}
                      </span>
                      {cf.bitRange && (
                        <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
                          {cf.bitRange}
                        </span>
                      )}
                    </div>
                  ))}
                </div>

                {/* GSM-FR LARc Vocal-Tract Filter Coefficients */}
                {analysis.larcCoefficients && (
                  <div className="border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-3">
                    <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      GSM 06.10 LARc[1..8] Vocal-Tract Reflection Coefficients (36 bits)
                    </div>
                    <div className="grid grid-cols-4 sm:grid-cols-8 gap-2">
                      {analysis.larcCoefficients.map((val, i) => {
                        const maxVal = [63, 63, 31, 31, 15, 15, 7, 7][i] ?? 31;
                        const pct = Math.max(8, Math.round((val / maxVal) * 100));
                        return (
                          <div
                            key={i}
                            className="p-2 border border-slate-200 dark:border-slate-800 rounded bg-slate-50 dark:bg-slate-950/60 text-center space-y-1.5"
                          >
                            <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                              LARc[{i + 1}]
                            </div>
                            <div className="h-10 flex items-end justify-center">
                              <div
                                className="w-4 bg-slate-800 dark:bg-slate-300 rounded-xs"
                                style={{ height: `${pct}%` }}
                              />
                            </div>
                            <div className="text-xs font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                              {val}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* GSM-FR 4 x 5ms RPE-LTP Subframe Table */}
                {analysis.frSubframes && (
                  <div className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                    <div className="px-4 py-2.5 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-900 dark:text-slate-100">
                      RPE-LTP Subframe Parameters (4 × 5 ms · 56 bits each)
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse text-xs font-mono">
                        <thead>
                          <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                            <th className="py-2 px-3 whitespace-nowrap">Subframe</th>
                            <th className="py-2 px-3 whitespace-nowrap">Pitch Lag Nc (F0)</th>
                            <th className="py-2 px-3 whitespace-nowrap">Gain bc</th>
                            <th className="py-2 px-3 whitespace-nowrap">Grid Mc</th>
                            <th className="py-2 px-3 whitespace-nowrap">Amp xmaxc</th>
                            <th className="py-2 px-3 whitespace-nowrap">13 RPE Pulses xMc[0..12]</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                          {analysis.frSubframes.map((sf) => (
                            <tr key={sf.subframeIndex}>
                              <td className="py-2 px-3 text-slate-900 dark:text-slate-100 whitespace-nowrap">
                                SF{sf.subframeIndex} ({sf.timeRangeMs})
                              </td>
                              <td className="py-2 px-3 tabular-nums text-slate-800 dark:text-slate-200 whitespace-nowrap">
                                {sf.ltpLagNc} ({sf.pitchHz} Hz)
                              </td>
                              <td className="py-2 px-3 tabular-nums text-slate-700 dark:text-slate-300">
                                {sf.ltpGainBc}
                              </td>
                              <td className="py-2 px-3 tabular-nums text-slate-700 dark:text-slate-300">
                                {sf.gridMc}
                              </td>
                              <td className="py-2 px-3 tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                                {sf.blockAmpXmaxc} / 63
                              </td>
                              <td className="py-2 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                                [{sf.rpePulses.join(' ')}]
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}

            {activeTab === 'bytemap' && (
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2 text-[11px] font-mono">
                  {analysis.byteSegments.map((seg, i) => (
                    <span
                      key={i}
                      className={`px-2 py-0.5 border rounded ${SEGMENT_TONE_CLASSES[seg.tone]}`}
                    >
                      B{seg.start}–{seg.end}: {seg.label}
                    </span>
                  ))}
                </div>

                <div className="flex flex-wrap gap-1.5 p-4 border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50/70 dark:bg-slate-950/60">
                  {Array.from(activeBytes).map((b, idx) => {
                    const seg = analysis.byteSegments.find((s) => idx >= s.start && idx <= s.end);
                    const cls = seg ? SEGMENT_TONE_CLASSES[seg.tone] : SEGMENT_TONE_CLASSES.payload;
                    return (
                      <div
                        key={idx}
                        title={`Byte ${idx}: 0x${b.toString(16).padStart(2, '0').toUpperCase()} (${b.toString(2).padStart(8, '0')}) — ${seg?.label ?? 'Payload'}`}
                        className={`px-2 py-1 border rounded font-mono text-xs tabular-nums ${cls}`}
                      >
                        <div className="text-[9px] opacity-70 text-center">{idx}</div>
                        <div className="font-semibold">
                          {b.toString(16).padStart(2, '0').toUpperCase()}
                        </div>
                      </div>
                    );
                  })}
                </div>

                <pre className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre">
                  {hexDump}
                </pre>
              </div>
            )}

            {activeTab === 'frames' && (
              <div className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden max-h-72 overflow-y-auto">
                <table className="w-full text-left border-collapse text-xs font-mono">
                  <thead className="sticky top-0 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <tr>
                      <th className="py-2 px-3 text-right">Frame</th>
                      <th className="py-2 px-3 text-right">GSM FN</th>
                      <th className="py-2 px-3">Timestamp</th>
                      <th className="py-2 px-3 text-right">Size</th>
                      <th className="py-2 px-3 text-right">RF dBm</th>
                      <th className="py-2 px-3">Payload Hex</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {target.frames.map((vf, idx) => {
                      const active = idx === selectedIdx;
                      return (
                        <tr
                          key={`${vf.frame}-${idx}`}
                          onClick={() => {
                            setSelectedIdx(idx);
                            setActiveTab('codec');
                          }}
                          className={`cursor-pointer ${
                            active
                              ? 'bg-slate-100 dark:bg-slate-800/80 font-semibold'
                              : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                          }`}
                        >
                          <td className="py-2 px-3 text-right tabular-nums text-slate-900 dark:text-slate-100">
                            #{vf.frame}
                          </td>
                          <td className="py-2 px-3 text-right tabular-nums text-slate-600 dark:text-slate-400">
                            {vf.gsmFn}
                          </td>
                          <td className="py-2 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                            {vf.timestamp}
                          </td>
                          <td className="py-2 px-3 text-right tabular-nums text-slate-700 dark:text-slate-300">
                            {vf.payloadBytes} B
                          </td>
                          <td className="py-2 px-3 text-right tabular-nums text-slate-700 dark:text-slate-300">
                            {vf.signalDbm}
                          </td>
                          <td className="py-2 px-3 text-slate-500 dark:text-slate-400 truncate max-w-xs">
                            {vf.payloadHex}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
