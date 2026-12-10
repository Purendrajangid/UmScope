import { useMemo, useState } from 'react';
import { Radio, Search } from 'lucide-react';
import { arfcnToFrequency, timingAdvanceToMeters } from '../engine/decoders';
import type {
  ForensicsReport,
  ImmediateAssignmentRecord,
  PacketInspectRequest,
  PagingRecord,
  UssdRecord,
} from '../engine/types';
import { severityTextClass } from './OverviewView';

interface PagingUssdViewProps {
  report: ForensicsReport;
  alertsOnly: boolean;
  onInspectPacket: (req: PacketInspectRequest) => void;
}

function buildPagingInspectRequest(pe: PagingRecord): PacketInspectRequest {
  const freq = arfcnToFrequency(pe.arfcn);
  return {
    frame: pe.frame,
    title: `RR Paging Request ${pe.pagingType} (${pe.identityType})`,
    subtitle: `${pe.identity} · ARFCN ${pe.arfcn}${freq.valid ? ` (${freq.downlinkMhz} MHz DL)` : ''}`,
    severity: pe.identityType === 'IMSI' ? 'HIGH' : 'INFO',
    findingSummary: [
      { label: 'Paging Message Type', value: `RR Paging Request ${pe.pagingType}` },
      { label: 'Identity Type', value: pe.identityType },
      { label: 'Paged Identity', value: pe.identity },
      { label: 'Resolved Permanent IMSI', value: pe.resolvedImsi || 'Unmapped TMSI' },
      { label: 'Channel Needed', value: pe.channelNeeded },
      {
        label: 'Carrier ARFCN / Freq',
        value: freq.valid
          ? `ARFCN ${pe.arfcn} · ${freq.band} (${freq.downlinkMhz} MHz DL / ${freq.uplinkMhz} MHz UL)`
          : `ARFCN ${pe.arfcn || '-'}`,
      },
    ],
  };
}

function buildImmAssignInspectRequest(ia: ImmediateAssignmentRecord): PacketInspectRequest {
  const taInfo = timingAdvanceToMeters(ia.timingAdvance);
  const arfcnStr = ia.targetArfcn !== undefined ? String(ia.targetArfcn) : ia.sourceArfcn;
  const freq = arfcnToFrequency(arfcnStr);
  return {
    frame: ia.frame,
    title: `RR Immediate Assignment (${ia.channelType} · TS ${ia.timeslot})`,
    subtitle: `TA ${ia.timingAdvance} (${taInfo.label}) · RACH Ref 0x${ia.requestReference.toString(16).padStart(2, '0').toUpperCase()}`,
    severity: 'INFO',
    findingSummary: [
      { label: 'Granted Channel', value: `${ia.channelType} · Timeslot ${ia.timeslot}` },
      {
        label: 'RF Allocation',
        value: ia.hopping
          ? `Frequency Hopping (MAIO ${ia.maio ?? '-'}, HSN ${ia.hsn ?? '-'})`
          : `ARFCN ${arfcnStr}${freq.valid ? ` (${freq.downlinkMhz} MHz DL)` : ''}`,
      },
      { label: 'Timing Advance (TA)', value: `TA ${ia.timingAdvance} (${taInfo.roundTripUs} µs RTT)` },
      { label: 'Estimated BTS Distance', value: taInfo.label },
      {
        label: 'RACH Request Reference',
        value: `0x${ia.requestReference.toString(16).padStart(2, '0').toUpperCase()}`,
      },
    ],
  };
}

function buildUssdInspectRequest(u: UssdRecord): PacketInspectRequest {
  return {
    frame: u.frame,
    title: `USSD ${u.messageType} (${u.direction})`,
    subtitle: `${u.operation} · ${u.cipherState}`,
    severity: u.cipherRisk,
    findingSummary: [
      { label: 'Direction', value: u.direction },
      { label: 'SS Message Type', value: u.messageType },
      { label: 'ASN.1 Operation', value: u.operation },
      { label: 'Data Coding Scheme', value: u.dcs },
      { label: 'Ciphering State', value: `${u.cipherState} (${u.cipherRisk})` },
      { label: 'Subscriber', value: u.subscriber || '-' },
      { label: 'Decoded USSD String', value: u.text || '(empty)' },
      { label: 'Raw USSD Hex', value: u.rawHex || '-' },
    ],
  };
}

export function PagingUssdView({
  report,
  alertsOnly,
  onInspectPacket,
}: PagingUssdViewProps) {
  const [query, setQuery] = useState('');
  const [pagingFilter, setPagingFilter] = useState<'ALL' | 'IMSI' | 'TMSI'>('ALL');
  const [pagingLimit, setPagingLimit] = useState(50);
  const [immLimit, setImmLimit] = useState(50);

  const pagingEvents = report.pagingEvents ?? [];
  const pagingStats = report.pagingStats ?? {
    totalRequests: 0,
    imsiPages: 0,
    tmsiPages: 0,
    uniquePagedImsis: 0,
    uniquePagedTmsis: 0,
  };
  const immAssignments = report.immAssignments ?? [];
  const immAssignmentTotal = report.immAssignmentTotal ?? 0;
  const ussdMessages = report.ussdMessages ?? [];

  const effectivePagingFilter = alertsOnly ? 'IMSI' : pagingFilter;

  const filteredUssd = useMemo(() => {
    const q = query.trim().toLowerCase();
    return ussdMessages.filter((u) => {
      if (alertsOnly && u.cipherRisk === 'OK') return false;
      if (!q) return true;
      return (
        u.text.toLowerCase().includes(q) ||
        u.operation.toLowerCase().includes(q) ||
        u.subscriber.toLowerCase().includes(q) ||
        u.frame.includes(q)
      );
    });
  }, [ussdMessages, alertsOnly, query]);

  const filteredPaging = useMemo(() => {
    const q = query.trim().toLowerCase();
    return pagingEvents.filter((pe) => {
      if (effectivePagingFilter === 'IMSI' && pe.identityType !== 'IMSI') return false;
      if (effectivePagingFilter === 'TMSI' && pe.identityType !== 'TMSI') return false;
      if (!q) return true;
      return (
        pe.identity.toLowerCase().includes(q) ||
        pe.resolvedImsi.toLowerCase().includes(q) ||
        pe.arfcn.includes(q) ||
        pe.frame.includes(q)
      );
    });
  }, [pagingEvents, effectivePagingFilter, query]);

  const filteredImm = useMemo(() => {
    const q = query.trim().toLowerCase();
    return immAssignments.filter((ia) => {
      if (!q) return true;
      return (
        ia.channelType.toLowerCase().includes(q) ||
        ia.sourceArfcn.includes(q) ||
        String(ia.targetArfcn ?? '').includes(q) ||
        `ta ${ia.timingAdvance}`.includes(q) ||
        ia.frame.includes(q)
      );
    });
  }, [immAssignments, query]);

  // Timing Advance distance distribution buckets
  const taSummary = useMemo(() => {
    const buckets = [
      { label: '0 – 554 m (TA 0)', count: 0 },
      { label: '0.55 – 1.66 km (TA 1–2)', count: 0 },
      { label: '1.66 – 3.32 km (TA 3–5)', count: 0 },
      { label: '3.32 – 6.65 km (TA 6–11)', count: 0 },
      { label: '> 6.65 km (TA 12–63)', count: 0 },
    ];
    let taSum = 0;
    let maxTa = 0;
    for (const ia of immAssignments) {
      taSum += ia.timingAdvance;
      if (ia.timingAdvance > maxTa) maxTa = ia.timingAdvance;
      if (ia.timingAdvance === 0) buckets[0].count += 1;
      else if (ia.timingAdvance <= 2) buckets[1].count += 1;
      else if (ia.timingAdvance <= 5) buckets[2].count += 1;
      else if (ia.timingAdvance <= 11) buckets[3].count += 1;
      else buckets[4].count += 1;
    }
    const avgTa = immAssignments.length > 0 ? taSum / immAssignments.length : 0;
    const maxBucket = Math.max(1, ...buckets.map((b) => b.count));
    return { buckets, avgTa, maxTa, maxBucket };
  }, [immAssignments]);

  const totalIdentityPages = pagingStats.imsiPages + pagingStats.tmsiPages;
  const imsiPageRatio =
    totalIdentityPages > 0 ? (pagingStats.imsiPages / totalIdentityPages) * 100 : 0;

  return (
    <div className="space-y-8">
      {/* Header & Search */}
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Broadcast Paging, Timing Advance & USSD Intelligence
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Passive PCH subscriber paging audit (IMSI vs TMSI), AGCH Immediate Assignment Timing Advance distance estimation, and 3GPP TS 24.080 USSD session extraction.
          </p>
        </div>

        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter IMSI, TMSI, USSD text, TA..."
            aria-label="Filter paging, timing advance, and USSD"
            className="pl-9 pr-3 py-1.5 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300 w-64"
          />
        </div>
      </div>

      {/* 4-Metric KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Broadcast Paging Requests</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {pagingStats.totalRequests.toLocaleString()}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {pagingStats.uniquePagedTmsis} unique TMSIs · {pagingStats.uniquePagedImsis} IMSIs
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Cleartext IMSI Paging</div>
          <div
            className={`mt-1 text-xl font-semibold font-mono tabular-nums ${
              pagingStats.imsiPages > 0
                ? 'text-red-700 dark:text-red-400'
                : 'text-emerald-700 dark:text-emerald-400'
            }`}
          >
            {pagingStats.imsiPages.toLocaleString()}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {totalIdentityPages > 0
              ? `${imsiPageRatio.toFixed(1)}% of all paged IDs`
              : 'No paging broadcasts'}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Immediate Assignments (AGCH)</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {immAssignmentTotal.toLocaleString()}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {immAssignments.length > 0
              ? `Avg TA ${taSummary.avgTa.toFixed(1)} (~${Math.round(taSummary.avgTa * 554)} m)`
              : 'No Timing Advance samples'}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">USSD / SS Messages (PD 0x0B)</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {ussdMessages.length.toLocaleString()}
          </div>
          <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {ussdMessages.filter((u) => u.cipherRisk !== 'OK').length} unencrypted / weak cipher
          </div>
        </div>
      </div>

      {/* SECTION 1: USSD & Supplementary Services */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              USSD & Supplementary Service Sessions ({filteredUssd.length})
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Decoded 3GPP TS 24.080 Facility ASN.1 payloads (e.g., *#21# forwarding checks, prepaid balance queries, service menus). Click any row for full packet details.
            </p>
          </div>
        </div>

        {filteredUssd.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            {ussdMessages.length === 0
              ? 'No USSD or Supplementary Service (PD 0x0B) frames detected in this capture.'
              : 'No USSD frames match the active filter.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Frame</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Direction & Type</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">SS Operation</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Cipher & Risk</th>
                  <th className="py-2.5 px-4 min-w-[260px]">Decoded USSD Payload</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredUssd.map((u) => (
                  <tr
                    key={u.id}
                    onClick={() => onInspectPacket(buildUssdInspectRequest(u))}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4 whitespace-nowrap">
                      #{u.frame}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs whitespace-nowrap">
                      <div className="text-slate-900 dark:text-slate-100">{u.direction}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {u.messageType} · {u.dcs}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      <div>{u.operation}</div>
                      {u.subscriber && (
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          Sub: {u.subscriber}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs whitespace-nowrap">
                      <span className={severityTextClass(u.cipherRisk)}>{u.cipherRisk}</span>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {u.cipherState}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-900 dark:text-slate-100 break-words">
                      {u.text || '(binary / empty USSD string)'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* SECTION 2: Timing Advance Distance Profile & Immediate Assignments */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Radio className="w-4 h-4 text-slate-500 dark:text-slate-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Timing Advance (TA) Range Profile & Immediate Assignments ({immAssignmentTotal.toLocaleString()})
              </h3>
            </div>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Each Timing Advance unit equals 1 GSM bit period (3.692 µs RTT ≈ 554 meters from serving BTS). TA 0 indicates subscribers within ~554 m (common for nearby/indoor rogue BTS).
            </p>
          </div>
          {immAssignments.length > 0 && (
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
              Max TA {taSummary.maxTa} (~{((taSummary.maxTa + 1) * 0.554).toFixed(2)} km)
            </span>
          )}
        </div>

        {immAssignments.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No RR Immediate Assignment (0x3F) AGCH frames found in this capture.
          </div>
        ) : (
          <>
            {/* Distance Distribution Bars */}
            <div className="p-5 border-b border-slate-200 dark:border-slate-800 space-y-2.5">
              {taSummary.buckets.map((b) => {
                const pct = Math.round((b.count / taSummary.maxBucket) * 100);
                return (
                  <div key={b.label} className="grid grid-cols-12 items-center gap-3 text-xs">
                    <div className="col-span-5 sm:col-span-4 font-mono text-slate-700 dark:text-slate-300 truncate">
                      {b.label}
                    </div>
                    <div className="col-span-5 sm:col-span-6 h-2 bg-slate-100 dark:bg-slate-800 rounded overflow-hidden">
                      <div
                        className="h-full bg-slate-800 dark:bg-slate-200 rounded"
                        style={{ width: `${b.count > 0 ? Math.max(3, pct) : 0}%` }}
                      />
                    </div>
                    <div className="col-span-2 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                      {b.count.toLocaleString()}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Paginated Immediate Assignment Table */}
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4 text-right whitespace-nowrap">Frame</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Granted Channel</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">RF Allocation & Freq</th>
                    <th className="py-2.5 px-3 text-right whitespace-nowrap">Timing Advance</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Est. BTS Distance</th>
                    <th className="py-2.5 px-4 text-right whitespace-nowrap">RACH Ref</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                  {filteredImm.slice(0, immLimit).map((ia, idx) => {
                    const taInfo = timingAdvanceToMeters(ia.timingAdvance);
                    const arfcnVal = ia.targetArfcn !== undefined ? String(ia.targetArfcn) : ia.sourceArfcn;
                    const freq = arfcnToFrequency(arfcnVal);
                    return (
                      <tr
                        key={`${ia.frame}-${idx}`}
                        onClick={() => onInspectPacket(buildImmAssignInspectRequest(ia))}
                        className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                      >
                        <td className="py-2.5 px-4 text-right tabular-nums text-slate-700 dark:text-slate-300 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4 whitespace-nowrap">
                          #{ia.frame}
                        </td>
                        <td className="py-2.5 px-3 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {ia.channelType} · TS {ia.timeslot}
                        </td>
                        <td className="py-2.5 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {ia.hopping
                            ? `Hopping (MAIO ${ia.maio ?? '-'}, HSN ${ia.hsn ?? '-'})`
                            : `ARFCN ${arfcnVal}${freq.valid ? ` · ${freq.downlinkMhz} MHz DL` : ''}`}
                        </td>
                        <td className="py-2.5 px-3 text-right tabular-nums font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          TA {ia.timingAdvance}
                        </td>
                        <td className="py-2.5 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {taInfo.label}
                        </td>
                        <td className="py-2.5 px-4 text-right tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          0x{ia.requestReference.toString(16).padStart(2, '0').toUpperCase()}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {filteredImm.length > immLimit && (
              <div className="p-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span className="font-mono tabular-nums">
                  Showing {immLimit} of {filteredImm.length} Immediate Assignments
                </span>
                <button
                  type="button"
                  onClick={() => setImmLimit((n) => n + 100)}
                  className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                >
                  Show 100 more
                </button>
              </div>
            )}
          </>
        )}
      </section>

      {/* SECTION 3: Broadcast Paging Requests (PCH Type 1 / 2 / 3) */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              PCH Broadcast Paging Requests ({filteredPaging.length.toLocaleString()}
              {pagingStats.imsiPages + pagingStats.tmsiPages > pagingEvents.length ? '+' : ''})
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Subscribers paged on the CCCH/PCH downlink. TMSIs correlated with Location Updating or TMSI Reallocation automatically display their resolved permanent IMSI.
            </p>
          </div>

          {!alertsOnly && (
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800 shrink-0">
              {([
                ['ALL', 'All Pages'],
                ['IMSI', `IMSI Only (${pagingStats.imsiPages})`],
                ['TMSI', `TMSI Only (${pagingStats.tmsiPages})`],
              ] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setPagingFilter(key)}
                  className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                    pagingFilter === key
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          )}
        </div>

        {filteredPaging.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            {pagingEvents.length === 0
              ? 'No non-idle RR Paging Request (Type 1/2/3) frames found in this capture.'
              : 'No paging records match the active filter.'}
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4 text-right whitespace-nowrap">Frame</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Paging Type</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">ID Type</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Paged Identity</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Resolved IMSI</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Channel Needed</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">ARFCN / Downlink</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono">
                  {filteredPaging.slice(0, pagingLimit).map((pe, idx) => {
                    const freq = arfcnToFrequency(pe.arfcn);
                    return (
                      <tr
                        key={`${pe.frame}-${pe.identity}-${idx}`}
                        onClick={() => onInspectPacket(buildPagingInspectRequest(pe))}
                        className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                      >
                        <td className="py-2.5 px-4 text-right tabular-nums text-slate-700 dark:text-slate-300 underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4 whitespace-nowrap">
                          #{pe.frame}
                        </td>
                        <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {pe.pagingType}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={
                              pe.identityType === 'IMSI'
                                ? 'text-red-700 dark:text-red-400 font-semibold'
                                : 'text-slate-700 dark:text-slate-300'
                            }
                          >
                            {pe.identityType}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {pe.identity}
                        </td>
                        <td className="py-2.5 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {pe.resolvedImsi || '-'}
                        </td>
                        <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {pe.channelNeeded}
                        </td>
                        <td className="py-2.5 px-4 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          ARFCN {pe.arfcn || '-'}
                          {freq.valid ? ` · ${freq.downlinkMhz} MHz` : ''}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {filteredPaging.length > pagingLimit && (
              <div className="p-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span className="font-mono tabular-nums">
                  Showing {pagingLimit} of {filteredPaging.length} Paging Requests
                </span>
                <button
                  type="button"
                  onClick={() => setPagingLimit((n) => n + 100)}
                  className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                >
                  Show 100 more
                </button>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}
