import { useMemo, useState } from 'react';
import { FileSearch, Search } from 'lucide-react';
import type { ForensicsReport, PacketInspectRequest, TimelineEvent } from '../engine/types';
import { severityTextClass } from './OverviewView';

interface AnalyticsViewProps {
  report: ForensicsReport;
  onNavigate: (tab: string) => void;
  onInspectPacket: (req: PacketInspectRequest) => void;
}

const PROTOCOL_LANES: Array<{
  key: 'CC' | 'SMS' | 'RR' | 'MM' | 'BCCH';
  label: string;
  desc: string;
}> = [
  { key: 'CC', label: 'CC', desc: 'Call Control' },
  { key: 'SMS', label: 'SMS', desc: 'SMS CP/RP/TP' },
  { key: 'RR', label: 'RR', desc: 'Radio Resource' },
  { key: 'MM', label: 'MM', desc: 'Mobility Mgmt' },
  { key: 'BCCH', label: 'BCCH', desc: 'Cell Broadcast' },
];

function eventNodeFill(ev: TimelineEvent): string {
  if (ev.severity === 'CRITICAL') return 'fill-red-600 dark:fill-red-500';
  if (ev.severity === 'HIGH') return 'fill-orange-600 dark:fill-orange-400';
  if (ev.severity === 'MEDIUM') return 'fill-amber-500 dark:fill-amber-400';
  switch (ev.layer) {
    case 'SMS':
      return 'fill-sky-600 dark:fill-sky-400';
    case 'CC':
      return 'fill-indigo-600 dark:fill-indigo-400';
    case 'RR':
      return 'fill-emerald-600 dark:fill-emerald-400';
    case 'MM':
      return 'fill-slate-700 dark:fill-slate-300';
    default:
      return 'fill-slate-400 dark:fill-slate-500';
  }
}

export function AnalyticsView({ report, onNavigate, onInspectPacket }: AnalyticsViewProps) {
  const [layerFilter, setLayerFilter] = useState<'ALL' | 'CC' | 'SMS' | 'RR' | 'MM' | 'BCCH'>('ALL');
  const [selectedEventIdx, setSelectedEventIdx] = useState<number | null>(null);
  const [pairQuery, setPairQuery] = useState('');
  const [pairSort, setPairSort] = useState<'exposure' | 'volume'>('exposure');

  // Capture time span
  const timeBounds = useMemo(() => {
    if (report.timeline.length === 0) {
      return { minEpoch: 0, maxEpoch: 0, spanSec: 0 };
    }
    let minEpoch = report.timeline[0].epochSec;
    let maxEpoch = report.timeline[0].epochSec;
    for (const ev of report.timeline) {
      if (ev.epochSec < minEpoch) minEpoch = ev.epochSec;
      if (ev.epochSec > maxEpoch) maxEpoch = ev.epochSec;
    }
    return { minEpoch, maxEpoch, spanSec: Math.max(0, maxEpoch - minEpoch) };
  }, [report.timeline]);

  const filteredTimeline = useMemo(() => {
    if (layerFilter === 'ALL') return report.timeline;
    return report.timeline.filter((ev) => ev.layer === layerFilter);
  }, [report.timeline, layerFilter]);

  const activeEvent = useMemo(() => {
    if (filteredTimeline.length === 0) return null;
    if (selectedEventIdx !== null && selectedEventIdx < filteredTimeline.length) {
      return filteredTimeline[selectedEventIdx];
    }
    // Default to first critical/high event if present, otherwise first event
    const critical = filteredTimeline.find((e) => e.severity === 'CRITICAL' || e.severity === 'HIGH');
    return critical ?? filteredTimeline[0];
  }, [filteredTimeline, selectedEventIdx]);

  // Exposure & SMS/Call analytics
  const metrics = useMemo(() => {
    const unencryptedCalls = report.calls.filter((c) => c.cipherRisk !== 'OK').length;
    const unencryptedSms = report.smsMessages.filter((s) => s.cipherRisk !== 'OK').length;
    const silentSms = report.smsMessages.filter((s) => s.isSilentType0).length;
    const flashSms = report.smsMessages.filter((s) => s.isFlashClass0).length;
    const sensitiveSms = report.smsMessages.filter((s) => s.hasSensitiveContent).length;
    const moSms = report.smsMessages.filter((s) => s.direction === 'MO (Submit)').length;
    const mtSms = report.smsMessages.filter((s) => s.direction === 'MT (Deliver)').length;

    const moCalls = report.calls.filter((c) => c.direction === 'MO (Outgoing)').length;
    const mtCalls = report.calls.filter((c) => c.direction === 'MT (Incoming)').length;
    const completedCalls = report.calls.filter((c) => c.callState === 'Completed').length;
    const restrictedCalls = report.calls.filter((c) =>
      c.callingPresentation.toLowerCase().includes('restricted')
    ).length;
    const durations = report.calls
      .map((c) => c.durationSec)
      .filter((d): d is number => d !== null && d >= 0);
    const avgDuration =
      durations.length > 0 ? durations.reduce((a, b) => a + b, 0) / durations.length : null;

    const activeLayers = (Object.keys(report.protocolCounts) as Array<keyof typeof report.protocolCounts>).filter(
      (k) => report.protocolCounts[k] > 0
    ).length;

    const criticalSmsTotal = report.smsMessages.filter(
      (s) => s.isSilentType0 || s.isFlashClass0 || (s.hasSensitiveContent && s.cipherRisk !== 'OK')
    ).length;

    return {
      unencryptedCalls,
      unencryptedSms,
      totalUnencryptedComms: unencryptedCalls + unencryptedSms,
      silentSms,
      flashSms,
      sensitiveSms,
      moSms,
      mtSms,
      moCalls,
      mtCalls,
      completedCalls,
      restrictedCalls,
      avgDuration,
      activeLayers,
      criticalSmsTotal,
    };
  }, [report]);

  // Protocol bar distribution
  const protocolBars = useMemo(() => {
    const keys: Array<'RR' | 'MM' | 'CC' | 'SMS' | 'BCCH' | 'OTHER'> = [
      'CC',
      'SMS',
      'RR',
      'MM',
      'BCCH',
      'OTHER',
    ];
    const total = Math.max(
      1,
      keys.reduce((acc, k) => acc + (report.protocolCounts[k] ?? 0), 0)
    );
    return keys
      .map((k) => ({
        key: k,
        count: report.protocolCounts[k] ?? 0,
        pct: Math.round(((report.protocolCounts[k] ?? 0) / total) * 100),
      }))
      .filter((row) => row.key !== 'OTHER' || row.count > 0);
  }, [report.protocolCounts]);

  // Traffic ciphering posture across Calls + SMS
  const trafficCipherBreakdown = useMemo(() => {
    const map = new Map<string, { label: string; count: number; risk: 'CRITICAL' | 'WARNING' | 'OK' }>();
    const add = (label: string, risk: 'CRITICAL' | 'WARNING' | 'OK') => {
      const existing = map.get(label);
      if (existing) existing.count += 1;
      else map.set(label, { label, count: 1, risk });
    };
    for (const c of report.calls) add(c.cipherState, c.cipherRisk);
    for (const s of report.smsMessages) add(s.cipherState, s.cipherRisk);
    const total = Math.max(1, report.calls.length + report.smsMessages.length);
    return Array.from(map.values())
      .sort((a, b) => b.count - a.count)
      .map((item) => ({
        ...item,
        pct: Math.round((item.count / total) * 100),
      }));
  }, [report.calls, report.smsMessages]);

  // Filtered & sorted communication pair matrix
  const filteredPairs = useMemo(() => {
    const q = pairQuery.trim().toLowerCase();
    const list = report.commPairs.filter((p) => {
      if (!q) return true;
      return (
        p.partyA.toLowerCase().includes(q) ||
        p.partyB.toLowerCase().includes(q) ||
        p.channels.some((ch) => ch.toLowerCase().includes(q))
      );
    });
    return [...list].sort((a, b) => {
      if (pairSort === 'exposure') {
        if (b.unencryptedCount !== a.unencryptedCount) {
          return b.unencryptedCount - a.unencryptedCount;
        }
        return b.callCount + b.smsCount - (a.callCount + a.smsCount);
      }
      const volDiff = b.callCount + b.smsCount - (a.callCount + a.smsCount);
      if (volDiff !== 0) return volDiff;
      return b.unencryptedCount - a.unencryptedCount;
    });
  }, [report.commPairs, pairQuery, pairSort]);

  // SVG Timeline geometry
  const svgWidth = 920;
  const leftMargin = 92;
  const rightMargin = 24;
  const topMargin = 22;
  const laneHeight = 42;
  const plotWidth = svgWidth - leftMargin - rightMargin;
  const svgHeight = topMargin + PROTOCOL_LANES.length * laneHeight + 28;

  const getEventX = (ev: TimelineEvent, idx: number, total: number): number => {
    if (timeBounds.spanSec > 0) {
      const ratio = (ev.epochSec - timeBounds.minEpoch) / timeBounds.spanSec;
      return leftMargin + ratio * plotWidth;
    }
    if (total <= 1) return leftMargin + plotWidth / 2;
    return leftMargin + (idx / (total - 1)) * plotWidth;
  };

  const getLaneY = (layer: TimelineEvent['layer']): number => {
    const idx = PROTOCOL_LANES.findIndex((l) => l.key === layer);
    const resolvedIdx = idx >= 0 ? idx : PROTOCOL_LANES.length - 1;
    return topMargin + resolvedIdx * laneHeight + laneHeight / 2;
  };

  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          Forensics Analytics & Communication Overview
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Chronological protocol signaling map, ciphering exposure profile across voice and SMS traffic, and Calling↔Called communication pair matrix.
        </p>
      </div>

      {/* Analytics KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Signaling Events Mapped</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {report.timeline.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {metrics.activeLayers} protocol layers · {timeBounds.spanSec.toFixed(1)}s span
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Communication Pairs</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {report.commPairs.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {report.calls.length} voice calls · {report.smsMessages.length} SMS PDUs
          </div>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('calls-sms')}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors"
        >
          <div className="text-xs text-slate-500 dark:text-slate-400">Unencrypted / Weak-Cipher Traffic</div>
          <div
            className={`mt-1.5 text-2xl font-semibold font-mono tabular-nums ${
              metrics.totalUnencryptedComms > 0
                ? 'text-red-700 dark:text-red-400'
                : 'text-emerald-700 dark:text-emerald-400'
            }`}
          >
            {metrics.totalUnencryptedComms}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {metrics.unencryptedCalls} calls · {metrics.unencryptedSms} SMS exposed
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('calls-sms')}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors"
        >
          <div className="text-xs text-slate-500 dark:text-slate-400">Critical GSM SMS Findings</div>
          <div
            className={`mt-1.5 text-2xl font-semibold font-mono tabular-nums ${
              metrics.criticalSmsTotal > 0
                ? 'text-red-700 dark:text-red-400'
                : 'text-emerald-700 dark:text-emerald-400'
            }`}
          >
            {metrics.criticalSmsTotal}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {metrics.silentSms} Silent Type 0 · {metrics.flashSms} Flash · {metrics.sensitiveSms} OTP/URL
          </div>
        </button>
      </div>

      {/* Interactive SVG Signaling Activity Timeline */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Chronological GSM Signaling Timeline
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Click any signaling node to inspect frame metadata, channel allocation, and anomaly severity across protocol layers
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800 self-start">
            {(['ALL', 'CC', 'SMS', 'RR', 'MM', 'BCCH'] as const).map((layer) => (
              <button
                key={layer}
                type="button"
                onClick={() => {
                  setLayerFilter(layer);
                  setSelectedEventIdx(null);
                }}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  layerFilter === layer
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {layer === 'ALL' ? 'All Layers' : layer}
              </button>
            ))}
          </div>
        </div>

        {filteredTimeline.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No signaling events recorded for this protocol filter.
          </div>
        ) : (
          <div className="p-5 space-y-4">
            <div className="overflow-x-auto">
              <svg
                viewBox={`0 0 ${svgWidth} ${svgHeight}`}
                className="w-full min-w-[680px] h-auto select-none"
                role="img"
                aria-label="GSM Signaling Timeline across CC, SMS, RR, MM, and BCCH protocol lanes"
              >
                {/* Horizontal protocol lanes */}
                {PROTOCOL_LANES.map((lane, i) => {
                  const yTop = topMargin + i * laneHeight;
                  const yMid = yTop + laneHeight / 2;
                  return (
                    <g key={lane.key}>
                      <line
                        x1={leftMargin}
                        y1={yMid}
                        x2={svgWidth - rightMargin}
                        y2={yMid}
                        className="stroke-slate-200 dark:stroke-slate-800"
                        strokeWidth={1}
                      />
                      <text
                        x={leftMargin - 12}
                        y={yMid - 3}
                        textAnchor="end"
                        className="fill-slate-900 dark:fill-slate-100 font-mono text-[11px] font-semibold"
                      >
                        {lane.label}
                      </text>
                      <text
                        x={leftMargin - 12}
                        y={yMid + 10}
                        textAnchor="end"
                        className="fill-slate-400 dark:fill-slate-500 text-[9px]"
                      >
                        {lane.desc}
                      </text>
                    </g>
                  );
                })}

                {/* Vertical time grid ticks */}
                {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                  const x = leftMargin + frac * plotWidth;
                  const labelSec = (frac * timeBounds.spanSec).toFixed(1);
                  return (
                    <g key={frac}>
                      <line
                        x1={x}
                        y1={topMargin}
                        x2={x}
                        y2={topMargin + PROTOCOL_LANES.length * laneHeight}
                        className="stroke-slate-100 dark:stroke-slate-800/70"
                        strokeDasharray="3 3"
                      />
                      <text
                        x={x}
                        y={svgHeight - 6}
                        textAnchor={frac === 0 ? 'start' : frac === 1 ? 'end' : 'middle'}
                        className="fill-slate-400 dark:fill-slate-500 font-mono text-[10px]"
                      >
                        +{labelSec}s
                      </text>
                    </g>
                  );
                })}

                {/* Event nodes */}
                {filteredTimeline.map((ev, idx) => {
                  const cx = getEventX(ev, idx, filteredTimeline.length);
                  const cy = getLaneY(ev.layer);
                  const isSelected = activeEvent?.frame === ev.frame && activeEvent?.label === ev.label;
                  const radius = ev.severity === 'CRITICAL' ? 6.5 : ev.severity === 'HIGH' ? 5.5 : 4.5;
                  return (
                    <g
                      key={`${ev.frame}-${idx}`}
                      onClick={() => {
                        setSelectedEventIdx(idx);
                        onInspectPacket({
                          frame: ev.frame,
                          title: `${ev.layer} Signaling: ${ev.label}`,
                          subtitle: `${ev.channel} · ${ev.timestamp}`,
                          severity: ev.severity,
                        });
                      }}
                      onMouseEnter={() => setSelectedEventIdx(idx)}
                      className="cursor-pointer"
                    >
                      {isSelected && (
                        <circle
                          cx={cx}
                          cy={cy}
                          r={radius + 4}
                          className="fill-none stroke-slate-900 dark:stroke-slate-100"
                          strokeWidth={1.5}
                        />
                      )}
                      <circle
                        cx={cx}
                        cy={cy}
                        r={radius}
                        className={`${eventNodeFill(ev)} stroke-white dark:stroke-slate-900`}
                        strokeWidth={1.5}
                      />
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Selected Event Inspector Strip */}
            {activeEvent && (
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex flex-col md:flex-row md:items-center md:justify-between gap-3 text-xs">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    Frame #{activeEvent.frame}
                  </span>
                  <span className="text-slate-400" aria-hidden="true">·</span>
                  <span className="font-mono text-slate-600 dark:text-slate-400">
                    {activeEvent.timestamp}
                  </span>
                  <span className="text-slate-400" aria-hidden="true">·</span>
                  <span className="font-mono font-medium text-slate-800 dark:text-slate-200">
                    {activeEvent.layer}
                  </span>
                  <span className="text-slate-400" aria-hidden="true">·</span>
                  <span className="font-medium text-slate-900 dark:text-slate-100">
                    {activeEvent.label}
                  </span>
                </div>
                <div className="flex items-center gap-3 font-mono whitespace-nowrap shrink-0">
                  <span className="text-slate-500 dark:text-slate-400">{activeEvent.channel}</span>
                  <span className="text-slate-400" aria-hidden="true">·</span>
                  <span className={severityTextClass(activeEvent.severity)}>
                    {activeEvent.severity}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      onInspectPacket({
                        frame: activeEvent.frame,
                        title: `${activeEvent.layer} Signaling: ${activeEvent.label}`,
                        subtitle: `${activeEvent.channel} · ${activeEvent.timestamp}`,
                        severity: activeEvent.severity,
                      })
                    }
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-sans font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                  >
                    <FileSearch className="w-3.5 h-3.5" />
                    Full Packet #{activeEvent.frame}
                  </button>
                </div>
              </div>
            )}

            {/* Compact Legend */}
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[11px] text-slate-500 dark:text-slate-400 pt-1">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-red-600 dark:bg-red-500 inline-block" />
                Critical Alert
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-orange-600 dark:bg-orange-400 inline-block" />
                High Alert
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500 dark:bg-amber-400 inline-block" />
                Medium Warning
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-indigo-600 dark:bg-indigo-400 inline-block" />
                Nominal CC
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-sky-600 dark:bg-sky-400 inline-block" />
                Nominal SMS
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-600 dark:bg-emerald-400 inline-block" />
                Nominal RR
              </span>
            </div>
          </div>
        )}
      </section>

      {/* Two-Column Breakdown: Protocol/Cipher Posture + SMS & Voice Triage */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Protocol Layer & Traffic Ciphering Posture */}
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Protocol Layer Distribution & Traffic Ciphering
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Signaling volume by 3GPP layer and active cipher state across calls and SMS
            </p>
          </div>
          <div className="p-5 space-y-6">
            {/* Protocol Bars */}
            <div className="space-y-3">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Signaling Volume by Layer
              </div>
              {protocolBars.map((row) => (
                <div key={row.key} className="space-y-1">
                  <div className="flex items-center justify-between text-xs font-mono tabular-nums">
                    <span className="font-medium text-slate-800 dark:text-slate-200">{row.key}</span>
                    <span className="text-slate-500 dark:text-slate-400">
                      {row.count} frames · {row.pct}%
                    </span>
                  </div>
                  <div className="h-2 w-full bg-slate-100 dark:bg-slate-800 rounded-xs overflow-hidden">
                    <div
                      className="h-full bg-slate-800 dark:bg-slate-200 transition-all"
                      style={{ width: `${row.pct}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>

            {/* Traffic Ciphering Exposure */}
            <div className="pt-5 border-t border-slate-200 dark:border-slate-800 space-y-3">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Active Cipher State on Voice Calls & SMS PDUs
              </div>
              {trafficCipherBreakdown.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  No voice calls or SMS messages observed.
                </p>
              ) : (
                trafficCipherBreakdown.map((item) => (
                  <div key={item.label} className="space-y-1">
                    <div className="flex items-center justify-between text-xs font-mono tabular-nums">
                      <span className="text-slate-800 dark:text-slate-200 truncate pr-3">{item.label}</span>
                      <span className="whitespace-nowrap shrink-0">
                        <span className={severityTextClass(item.risk)}>{item.risk}</span>
                        <span className="text-slate-400 mx-1.5" aria-hidden="true">·</span>
                        <span className="text-slate-500 dark:text-slate-400">
                          {item.count} ({item.pct}%)
                        </span>
                      </span>
                    </div>
                    <div className="h-2 w-full bg-slate-100 dark:bg-slate-800 rounded-xs overflow-hidden">
                      <div
                        className={`h-full transition-all ${
                          item.risk === 'CRITICAL'
                            ? 'bg-red-600 dark:bg-red-500'
                            : item.risk === 'WARNING'
                              ? 'bg-amber-500 dark:bg-amber-400'
                              : 'bg-emerald-600 dark:bg-emerald-500'
                        }`}
                        style={{ width: `${item.pct}%` }}
                      />
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </section>

        {/* GSM SMS & Call Control Forensic Triage */}
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                GSM SMS & Voice Call Security Triage
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                High-priority SMS indicators and Calling/Called party call metrics
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('calls-sms')}
              className="text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-950 dark:hover:text-white underline-offset-4 hover:underline whitespace-nowrap shrink-0"
            >
              Inspect Calls & SMS
            </button>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
            {/* SMS Triage Group */}
            <div className="px-5 py-3 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
              GSM SMS Forensic Indicators
            </div>
            <div className="px-5 py-2.5 flex items-center justify-between">
              <span className="text-slate-700 dark:text-slate-300">Extracted SMS Direction Mix</span>
              <span className="font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100">
                {metrics.moSms} MO Submit · {metrics.mtSms} MT Deliver
              </span>
            </div>
            <div className="px-5 py-2.5 flex items-center justify-between">
              <span className="text-slate-700 dark:text-slate-300">Type 0 Silent SMS (TP-PID 0x40)</span>
              <span
                className={`font-mono tabular-nums text-xs ${
                  metrics.silentSms > 0
                    ? 'text-red-700 dark:text-red-400 font-semibold'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {metrics.silentSms} detected
              </span>
            </div>
            <div className="px-5 py-2.5 flex items-center justify-between">
              <span className="text-slate-700 dark:text-slate-300">Class 0 Flash SMS (Immediate Display)</span>
              <span
                className={`font-mono tabular-nums text-xs ${
                  metrics.flashSms > 0
                    ? 'text-amber-700 dark:text-amber-400 font-semibold'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {metrics.flashSms} detected
              </span>
            </div>
            <div className="px-5 py-2.5 flex items-center justify-between">
              <span className="text-slate-700 dark:text-slate-300">Sensitive Payloads (OTP / 2FA / URL)</span>
              <span
                className={`font-mono tabular-nums text-xs ${
                  metrics.sensitiveSms > 0
                    ? 'text-red-700 dark:text-red-400 font-semibold'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {metrics.sensitiveSms} messages
              </span>
            </div>

            {/* Call Control Triage Group */}
            <div className="px-5 py-3 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
              Voice Call Setup & Party Metadata
            </div>
            <div className="px-5 py-2.5 flex items-center justify-between">
              <span className="text-slate-700 dark:text-slate-300">Call Direction Mix</span>
              <span className="font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100">
                {metrics.moCalls} MO Outgoing · {metrics.mtCalls} MT Incoming
              </span>
            </div>
            <div className="px-5 py-2.5 flex items-center justify-between">
              <span className="text-slate-700 dark:text-slate-300">Lifecycle Completion</span>
              <span className="font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100">
                {metrics.completedCalls} / {report.calls.length} completed
                {metrics.avgDuration !== null ? ` · avg ${metrics.avgDuration.toFixed(1)}s` : ''}
              </span>
            </div>
            <div className="px-5 py-2.5 flex items-center justify-between">
              <span className="text-slate-700 dark:text-slate-300">CLIR Restricted Calling Party</span>
              <span className="font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100">
                {metrics.restrictedCalls} call(s)
              </span>
            </div>
          </div>
        </section>
      </div>

      {/* Communication Pair Matrix */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Communication Pair Matrix (Calling ↔ Called & SMS Sender ↔ Recipient)
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Aggregated voice and SMS endpoints ranked by unencrypted exposure or message volume
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={pairQuery}
                onChange={(e) => setPairQuery(e.target.value)}
                placeholder="Filter party number or sender..."
                aria-label="Filter communication pairs"
                className="pl-9 pr-3 py-1.5 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300 w-56"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setPairSort('exposure')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  pairSort === 'exposure'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                By Risk
              </button>
              <button
                type="button"
                onClick={() => setPairSort('volume')}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  pairSort === 'volume'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                By Volume
              </button>
            </div>
          </div>
        </div>

        {filteredPairs.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No communication pairs match the current filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4">Originating / Calling Party</th>
                  <th className="py-2.5 px-4">Terminating / Called Party</th>
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Voice Calls</th>
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">SMS PDUs</th>
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Exposed Events</th>
                  <th className="py-2.5 px-4">Channels / Directions</th>
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Last Frame</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredPairs.map((pair, idx) => (
                  <tr
                    key={`${pair.partyA}-${pair.partyB}-${idx}`}
                    onClick={() =>
                      onInspectPacket({
                        frame: pair.lastSeenFrame,
                        title: `Communication Pair: ${pair.partyA} -> ${pair.partyB}`,
                        subtitle: `${pair.callCount} calls · ${pair.smsCount} SMS · ${pair.unencryptedCount} exposed`,
                        severity: pair.unencryptedCount > 0 ? 'HIGH' : 'OK',
                        findingSummary: [
                          { label: 'Originating / Calling Party', value: pair.partyA },
                          { label: 'Terminating / Called Party', value: pair.partyB },
                          { label: 'Voice Calls', value: String(pair.callCount) },
                          { label: 'SMS PDUs', value: String(pair.smsCount) },
                          { label: 'Unencrypted Exposure', value: String(pair.unencryptedCount) },
                          { label: 'Channels / Directions', value: pair.channels.join(', ') },
                        ],
                      })
                    }
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-3 px-4 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {pair.partyA}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {pair.partyB}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300">
                      {pair.callCount}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300">
                      {pair.smsCount}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs">
                      {pair.unencryptedCount > 0 ? (
                        <span className="text-red-700 dark:text-red-400 font-semibold">
                          {pair.unencryptedCount} EXPOSED
                        </span>
                      ) : (
                        <span className="text-emerald-700 dark:text-emerald-400">0</span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-500 dark:text-slate-400">
                      {pair.channels.join(' · ')}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                      #{pair.lastSeenFrame}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
