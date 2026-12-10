import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { ForensicsReport, PacketInspectRequest, SeverityLevel } from '../engine/types';
import { buildCallInspectRequest, buildSmsInspectRequest } from './CallsSmsView';

interface OverviewViewProps {
  report: ForensicsReport;
  alertsOnly: boolean;
  onNavigate: (tab: string) => void;
  onInspectPacket: (req: PacketInspectRequest) => void;
}

export function severityTextClass(sev: string): string {
  switch (sev) {
    case 'CRITICAL':
      return 'text-red-700 dark:text-red-400 font-semibold';
    case 'HIGH':
      return 'text-red-600 dark:text-red-400 font-medium';
    case 'WARNING':
    case 'MEDIUM':
      return 'text-amber-700 dark:text-amber-400 font-medium';
    case 'LOW':
      return 'text-sky-700 dark:text-sky-400 font-medium';
    case 'OK':
      return 'text-emerald-700 dark:text-emerald-400 font-medium';
    default:
      return 'text-slate-600 dark:text-slate-400';
  }
}

export function OverviewView({ report, alertsOnly, onNavigate, onInspectPacket }: OverviewViewProps) {
  const [sevFilter, setSevFilter] = useState<'ALL' | SeverityLevel>('ALL');
  const [query, setQuery] = useState('');

  const weakCipherEvents = useMemo(
    () => report.cipherEvents.filter((c) => c.status !== 'OK'),
    [report.cipherEvents]
  );

  const cipherBreakdown = useMemo(() => {
    const counts = new Map<string, { total: number; status: string }>();
    for (const c of report.cipherEvents) {
      const existing = counts.get(c.algorithm);
      if (existing) {
        existing.total += 1;
      } else {
        counts.set(c.algorithm, { total: 1, status: c.status });
      }
    }
    return Array.from(counts.entries());
  }, [report.cipherEvents]);

  const filteredAlerts = useMemo(() => {
    const q = query.trim().toLowerCase();
    return report.alerts.filter((a) => {
      if (sevFilter !== 'ALL' && a.severity !== sevFilter) return false;
      if (!q) return true;
      return (
        a.summary.toLowerCase().includes(q) ||
        a.details.toLowerCase().includes(q) ||
        a.category.toLowerCase().includes(q) ||
        a.frame.includes(q)
      );
    });
  }, [report.alerts, sevFilter, query]);

  const replayedCount = useMemo(
    () => report.authVectors.filter((v) => v.replayed).length,
    [report.authVectors]
  );

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          UmScope
        </h1>
        <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
          A forensic scope for the GSM Um air interface.
        </p>
      </div>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">GSM Signaling Frames</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {report.metadata.analyzedFrames}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {report.metadata.totalPacketsInFile} total packets · {report.metadata.sourceFormat}
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Security Anomalies</div>
          <div
            className={`mt-1.5 text-2xl font-semibold font-mono tabular-nums ${
              report.metadata.alertCounts.CRITICAL > 0
                ? 'text-red-700 dark:text-red-400'
                : report.alerts.length > 0
                  ? 'text-amber-700 dark:text-amber-400'
                  : 'text-emerald-700 dark:text-emerald-400'
            }`}
          >
            {report.alerts.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {report.metadata.alertCounts.CRITICAL} Critical · {report.metadata.alertCounts.HIGH} High ·{' '}
            {report.metadata.alertCounts.MEDIUM} Medium
          </div>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('subscribers')}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-slate-900 dark:focus-visible:ring-slate-300"
        >
          <div className="text-xs text-slate-500 dark:text-slate-400">Subscribers & Hardware</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {report.imsis.length + report.tmsis.length}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {report.imsis.length} IMSIs · {report.imeis.length} IMEIs · {report.tmsiMappings.length} correlated
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('cipher-auth')}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-slate-900 dark:focus-visible:ring-slate-300"
        >
          <div className="text-xs text-slate-500 dark:text-slate-400">Weak Ciphers & Auth Replays</div>
          <div
            className={`mt-1.5 text-2xl font-semibold font-mono tabular-nums ${
              weakCipherEvents.length > 0 || replayedCount > 0
                ? 'text-red-700 dark:text-red-400'
                : 'text-emerald-700 dark:text-emerald-400'
            }`}
          >
            {weakCipherEvents.length + replayedCount}
          </div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {weakCipherEvents.length} weak cipher · {replayedCount} replayed RAND
          </div>
        </button>
      </div>

      {/* IMSI-Catcher / Rogue BTS Anomaly Summary */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              IMSI-Catcher, Rogue BTS & Security Anomaly Summary
            </h2>
            <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
              Heuristic correlation across cipher downgrades, unencrypted IMSI requests, replayed RAND challenges, and LAC churn.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter anomalies..."
                aria-label="Filter anomalies"
                className="pl-9 pr-3 py-1.5 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300 w-52"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
              {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'] as const).map((level) => (
                <button
                  key={level}
                  type="button"
                  onClick={() => setSevFilter(level)}
                  className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                    sevFilter === level
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {level === 'ALL' ? 'All' : level.charAt(0) + level.slice(1).toLowerCase()}
                </button>
              ))}
            </div>
          </div>
        </div>

        {filteredAlerts.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              {report.alerts.length === 0
                ? 'No security anomalies detected in this capture.'
                : 'No anomalies match the active filter.'}
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {report.alerts.length === 0
                ? 'Ciphering commands, authentication challenges, and cell broadcast parameters appear nominal.'
                : 'Try clearing the search input or switching back to All severities.'}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 whitespace-nowrap">Severity</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Category</th>
                  <th className="py-2.5 px-4 whitespace-nowrap text-right">Frame</th>
                  <th className="py-2.5 px-4">Finding</th>
                  <th className="py-2.5 px-4">Forensic Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredAlerts.map((alert) => {
                  const hasFrame = alert.frame !== '-' && Boolean(report.packetsByFrame[alert.frame]);
                  return (
                    <tr
                      key={alert.id}
                      onClick={() => {
                        if (!hasFrame) return;
                        onInspectPacket({
                          frame: alert.frame,
                          title: alert.summary,
                          subtitle: `${alert.category} · ${alert.timestamp}`,
                          severity: alert.severity,
                          findingSummary: [
                            { label: 'Alert Severity', value: alert.severity },
                            { label: 'Category', value: alert.category },
                            { label: 'Frame', value: `#${alert.frame}` },
                            { label: 'Timestamp (UTC)', value: alert.timestamp },
                            { label: 'Finding', value: alert.summary },
                            { label: 'Forensic Evidence', value: alert.details },
                          ],
                        });
                      }}
                      className={`hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors ${
                        hasFrame ? 'cursor-pointer' : ''
                      }`}
                    >
                      <td className={`py-3 px-4 whitespace-nowrap font-mono text-xs ${severityTextClass(alert.severity)}`}>
                        {alert.severity}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap font-mono text-xs text-slate-600 dark:text-slate-400">
                        {alert.category}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                        {hasFrame ? (
                          <span className="underline decoration-slate-300 dark:decoration-slate-700 underline-offset-4">
                            #{alert.frame}
                          </span>
                        ) : (
                          '-'
                        )}
                      </td>
                      <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100">
                        {alert.summary}
                      </td>
                      <td className="py-3 px-4 text-slate-600 dark:text-slate-400 text-xs leading-relaxed max-w-xl">
                        {alert.details}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Critical GSM SMS & Voice Call Exposure Spotlight */}
      {(report.smsMessages.length > 0 || report.calls.length > 0) && (
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Critical GSM SMS & Calling / Called Party Spotlight
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Highest-risk extracted SMS payloads (Silent Type 0, Flash Class 0, cleartext OTPs) and voice call setups
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs font-medium">
              <button
                type="button"
                onClick={() => onNavigate('analytics')}
                className="text-slate-700 dark:text-slate-300 hover:text-slate-950 dark:hover:text-white underline-offset-4 hover:underline whitespace-nowrap shrink-0"
              >
                Open Analytics
              </button>
              <button
                type="button"
                onClick={() => onNavigate('calls-sms')}
                className="text-slate-700 dark:text-slate-300 hover:text-slate-950 dark:hover:text-white underline-offset-4 hover:underline whitespace-nowrap shrink-0"
              >
                Inspect all Calls & SMS
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
            {/* Highlighted GSM SMS */}
            <div className="p-5 space-y-3">
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Flagged GSM SMS Payloads
                </span>
                <span className="font-mono tabular-nums">{report.smsMessages.length} total</span>
              </div>
              {report.smsMessages.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">No SMS PDUs captured.</p>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800">
                  {report.smsMessages
                    .filter((s) => !alertsOnly || s.isSilentType0 || s.isFlashClass0 || s.hasSensitiveContent || s.cipherRisk !== 'OK')
                    .slice(0, 4)
                    .map((s, idx) => (
                      <button
                        key={s.id}
                        type="button"
                        onClick={() => onInspectPacket(buildSmsInspectRequest(s, idx))}
                        className="w-full text-left py-2.5 first:pt-0 last:pb-0 space-y-1 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors rounded px-1 -mx-1"
                      >
                        <div className="flex items-center justify-between gap-2 text-xs font-mono">
                          <span className="text-slate-900 dark:text-slate-100 truncate">
                            #{s.frame} · {s.sender || '-'} → {s.recipient || s.subscriber || '-'}
                          </span>
                          <span className={`whitespace-nowrap shrink-0 ${severityTextClass(s.isSilentType0 ? 'CRITICAL' : s.cipherRisk)}`}>
                            {s.isSilentType0
                              ? 'SILENT TYPE 0'
                              : s.isFlashClass0
                                ? 'FLASH CLASS 0'
                                : s.cipherState}
                          </span>
                        </div>
                        <div className="text-xs text-slate-600 dark:text-slate-400 truncate">
                          {s.text || '(empty user data)'}
                        </div>
                      </button>
                    ))}
                </div>
              )}
            </div>

            {/* Highlighted Calling / Called Party Setups */}
            <div className="p-5 space-y-3">
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Calling ↔ Called Party Voice Setups
                </span>
                <span className="font-mono tabular-nums">{report.calls.length} total</span>
              </div>
              {report.calls.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">No voice call setups captured.</p>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800">
                  {report.calls
                    .filter((c) => !alertsOnly || c.cipherRisk !== 'OK')
                    .slice(0, 4)
                    .map((c) => (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => onInspectPacket(buildCallInspectRequest(c))}
                        className="w-full text-left py-2.5 first:pt-0 last:pb-0 space-y-1 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors rounded px-1 -mx-1"
                      >
                        <div className="flex items-center justify-between gap-2 text-xs font-mono">
                          <span className="text-slate-900 dark:text-slate-100 truncate">
                            #{c.frame} · {c.callingNumber || '-'} → {c.calledNumber || '-'}
                          </span>
                          <span className={`whitespace-nowrap shrink-0 ${severityTextClass(c.cipherRisk)}`}>
                            {c.cipherState}
                          </span>
                        </div>
                        <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                          {c.direction} · {c.callState}
                          {c.durationSec !== null ? ` · ${c.durationSec.toFixed(1)}s` : ''}
                          {c.callingPresentation ? ` · ${c.callingPresentation}` : ''}
                        </div>
                      </button>
                    ))}
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {/* Weak Ciphering Focus (shown prominently in alerts-only mode) or Capture Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {alertsOnly ? 'Weak & Cleartext Ciphering Events' : 'Ciphering Algorithm Audit'}
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Observed RR Ciphering Mode Command directives
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('cipher-auth')}
              className="text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-950 dark:hover:text-white underline-offset-4 hover:underline whitespace-nowrap shrink-0"
            >
              Inspect all
            </button>
          </div>
          <div className="p-5">
            {cipherBreakdown.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">No Ciphering Mode Commands captured.</p>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {cipherBreakdown
                  .filter(([, info]) => !alertsOnly || info.status !== 'OK')
                  .map(([alg, info]) => (
                    <div key={alg} className="py-2.5 flex items-center justify-between gap-4 text-sm">
                      <span className="font-mono text-slate-900 dark:text-slate-100">{alg}</span>
                      <div className="flex items-center gap-3 font-mono tabular-nums text-xs">
                        <span className={severityTextClass(info.status)}>{info.status}</span>
                        <span className="text-slate-400" aria-hidden="true">·</span>
                        <span className="text-slate-600 dark:text-slate-400">{info.total} cmd(s)</span>
                      </div>
                    </div>
                  ))}
              </div>
            )}
          </div>
        </section>

        {!alertsOnly && (
          <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
            <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Extracted Artifact Inventory
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Quick jump to decoded signaling modules
                </p>
              </div>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {[
                { label: 'Communication Pairs & Timeline Analytics', count: report.commPairs.length, tab: 'analytics' },
                { label: 'TMSI to IMSI Correlations', count: report.tmsiMappings.length, tab: 'subscribers' },
                { label: 'Calling / Called Party Voice Records', count: report.calls.length, tab: 'calls-sms' },
                { label: 'Decoded GSM SMS PDUs (7-bit / UCS-2)', count: report.smsMessages.length, tab: 'calls-sms' },
                { label: 'Authentication Vectors (RAND / SRES)', count: report.authVectors.length, tab: 'cipher-auth' },
                { label: 'Observed Cell Towers (MCC/MNC/LAC/CI)', count: report.cellTowers.length, tab: 'cell-towers' },
              ].map((item) => (
                <button
                  key={item.label}
                  type="button"
                  onClick={() => onNavigate(item.tab)}
                  className="w-full px-5 py-3 flex items-center justify-between text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                >
                  <span className="text-sm text-slate-700 dark:text-slate-300">{item.label}</span>
                  <span className="font-mono tabular-nums text-sm font-medium text-slate-900 dark:text-slate-100">
                    {item.count}
                  </span>
                </button>
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
