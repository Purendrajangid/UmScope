import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { ForensicsReport, PacketInspectRequest } from '../engine/types';
import { severityTextClass } from './OverviewView';

interface CipherAuthViewProps {
  report: ForensicsReport;
  alertsOnly: boolean;
  onInspectPacket: (req: PacketInspectRequest) => void;
}

export function CipherAuthView({ report, alertsOnly, onInspectPacket }: CipherAuthViewProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const visibleCiphers = alertsOnly
    ? report.cipherEvents.filter((c) => c.status !== 'OK')
    : report.cipherEvents;

  const visibleAuth = alertsOnly
    ? report.authVectors.filter((v) => v.replayed)
    : report.authVectors;

  const copyText = (id: string, value: string) => {
    navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1600);
  };

  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          Ciphering Audit & Authentication Vectors
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          RR Ciphering Mode Command inspection (A5/0–A5/3) and MM Authentication Request/Response RAND–SRES pairs.
        </p>
      </div>

      {/* Ciphering Audit Table */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Ciphering & Encryption Audit (A5/x)
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Flags cleartext A5/0 (SC=0), broken A5/2 downgrades, and legacy A5/1 usage
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {visibleCiphers.length} command(s)
          </span>
        </div>

        {visibleCiphers.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            {alertsOnly
              ? 'No weak or unencrypted ciphering commands detected.'
              : 'No Ciphering Mode Command frames observed.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right">Frame</th>
                  <th className="py-2.5 px-4">Timestamp (UTC)</th>
                  <th className="py-2.5 px-4 text-right">SC</th>
                  <th className="py-2.5 px-4">Algorithm</th>
                  <th className="py-2.5 px-4">Audit Status</th>
                  <th className="py-2.5 px-4">Channel</th>
                  <th className="py-2.5 px-4">Subscriber</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {visibleCiphers.map((c, idx) => (
                  <tr
                    key={`${c.frame}-${idx}`}
                    onClick={() =>
                      onInspectPacket({
                        frame: c.frame,
                        title: `Ciphering Mode Command: ${c.algorithm}`,
                        subtitle: `${c.channel} · ${c.timestamp}`,
                        severity: c.status,
                        findingSummary: [
                          { label: 'Algorithm', value: c.algorithm },
                          { label: 'Start Ciphering (SC)', value: String(c.sc) },
                          { label: 'Audit Status', value: c.status },
                          { label: 'Channel', value: c.channel },
                          { label: 'Subscriber', value: c.subscriber || '-' },
                        ],
                      })
                    }
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                      #{c.frame}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {c.timestamp}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100">
                      {c.sc}
                    </td>
                    <td className="py-3 px-4 font-mono font-medium text-slate-900 dark:text-slate-100">
                      {c.algorithm}
                    </td>
                    <td className={`py-3 px-4 font-mono text-xs whitespace-nowrap ${severityTextClass(c.status)}`}>
                      {c.status}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {c.channel}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {c.subscriber || '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Authentication Vectors (RAND / SRES) */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Authentication Vectors (RAND / SRES) & Replay Detection
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              128-bit RAND challenges paired with 32-bit SRES responses; duplicate RANDs indicate active replay or COMP128 collision harvesting
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {visibleAuth.length} vector(s)
          </span>
        </div>

        {visibleAuth.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            {alertsOnly
              ? 'No replayed RAND challenges detected.'
              : 'No Authentication Request/Response pairs observed.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right">Req / Resp</th>
                  <th className="py-2.5 px-4">RAND (128-bit)</th>
                  <th className="py-2.5 px-4">SRES (32-bit)</th>
                  <th className="py-2.5 px-4">Replay Check</th>
                  <th className="py-2.5 px-4">Subscriber</th>
                  <th className="py-2.5 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {visibleAuth.map((v, idx) => {
                  const rowId = `auth-${idx}`;
                  const frames = [v.reqFrame, v.respFrame].filter(Boolean);
                  return (
                    <tr
                      key={rowId}
                      onClick={() => {
                        if (frames.length === 0) return;
                        onInspectPacket({
                          frame: frames[0],
                          title: v.replayed
                            ? 'Replayed Authentication Vector (RAND/SRES)'
                            : 'Authentication Vector (RAND/SRES)',
                          subtitle: `Subscriber: ${v.subscriber || 'Unknown'}`,
                          severity: v.replayed ? 'CRITICAL' : 'OK',
                          relatedFrames: frames,
                          findingSummary: [
                            { label: 'Request / Response Frames', value: `${v.reqFrame ? `#${v.reqFrame}` : '-'} / ${v.respFrame ? `#${v.respFrame}` : '-'}` },
                            { label: 'RAND (128-bit)', value: v.rand || '-' },
                            { label: 'SRES (32-bit)', value: v.sres || '-' },
                            { label: 'Replay Check', value: v.replayed ? 'REPLAYED RAND' : 'UNIQUE' },
                            { label: 'Subscriber', value: v.subscriber || '-' },
                          ],
                        });
                      }}
                      className={`cursor-pointer ${
                        v.replayed
                          ? 'bg-red-50/50 dark:bg-red-950/20 hover:bg-red-50 dark:hover:bg-red-950/30'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {v.reqFrame ? `#${v.reqFrame}` : '-'} / {v.respFrame ? `#${v.respFrame}` : '-'}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100 break-all">
                        {v.rand || '-'}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {v.sres || '-'}
                      </td>
                      <td className="py-3 px-4 font-mono text-xs whitespace-nowrap">
                        {v.replayed ? (
                          <span className="text-red-700 dark:text-red-400 font-semibold">REPLAYED RAND</span>
                        ) : (
                          <span className="text-emerald-700 dark:text-emerald-400 font-medium">UNIQUE</span>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-700 dark:text-slate-300">
                        {v.subscriber || '-'}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            copyText(rowId, `RAND=${v.rand} SRES=${v.sres}`);
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
                        >
                          {copiedId === rowId ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5" />
                              Copy
                            </>
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Defensive L2 Fill-Frame Randomization Audit (3GPP TS 44.006 §5.2) */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              L2 Fill-Frame Randomization Audit (3GPP TS 44.006 §5.2)
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Defensive known-plaintext risk assessment for static <span className="font-mono">0x2B</span> LAPDm trailing padding octets on legacy ciphered channels
            </p>
          </div>
          <span
            className={`text-xs font-mono font-semibold ${
              report.fillFrameAudit.staticFillOnWeakCipher > 0
                ? 'text-amber-700 dark:text-amber-400'
                : 'text-emerald-700 dark:text-emerald-400'
            }`}
          >
            {report.fillFrameAudit.staticFillOnWeakCipher > 0 ? 'HARDENING RECOMMENDED' : 'COMPLIANT'}
          </span>
        </div>

        <div className="p-5 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono tabular-nums">
            <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded">
              <div className="text-[11px] font-sans text-slate-500 dark:text-slate-400">Dedicated LAPDm Frames Audited</div>
              <div className="text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
                {report.fillFrameAudit.totalLapdmFrames.toLocaleString()}
              </div>
            </div>
            <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded">
              <div className="text-[11px] font-sans text-slate-500 dark:text-slate-400">Static 0x2B Padding Frames</div>
              <div className="text-lg font-semibold text-slate-900 dark:text-slate-100 mt-1">
                {report.fillFrameAudit.static2bFillFrames.toLocaleString()}
              </div>
            </div>
            <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded">
              <div className="text-[11px] font-sans text-slate-500 dark:text-slate-400">Static 0x2B Under Weak Cipher (A5/1–A5/2)</div>
              <div className={`text-lg font-semibold mt-1 ${report.fillFrameAudit.staticFillOnWeakCipher > 0 ? 'text-amber-700 dark:text-amber-400' : 'text-emerald-700 dark:text-emerald-400'}`}>
                {report.fillFrameAudit.staticFillOnWeakCipher.toLocaleString()}
              </div>
            </div>
          </div>

          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Legacy GSM base stations that pad short 23-byte LAPDm bursts with static <span className="font-mono text-slate-800 dark:text-slate-200">0x2B</span> octets create predictable plaintext blocks under A5/1 or A5/2 encryption. Defensive remediation: enable BTS L2 fill-frame randomization (3GPP TS 44.006 §5.2) and enforce A5/3 (KASUMI) or A5/4 ciphering across all sectors.
          </p>

          {report.fillFrameAudit.sampleFrames.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs text-slate-500 dark:text-slate-400 mr-1">Sample frames with static 0x2B padding:</span>
              {report.fillFrameAudit.sampleFrames.map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() =>
                    onInspectPacket({
                      frame: f,
                      title: `Static 0x2B LAPDm Fill Padding · Frame #${f}`,
                      subtitle: '3GPP TS 44.006 §5.2 Fill-Frame Randomization Audit',
                      severity: 'MEDIUM',
                      findingSummary: [
                        { label: 'Frame', value: `#${f}` },
                        { label: 'Observation', value: 'Contains >= 4 consecutive trailing 0x2B padding octets' },
                        { label: 'Recommendation', value: 'Enable BTS L2 fill-frame randomization & migrate to A5/3 or A5/4' },
                      ],
                    })
                  }
                  className="px-2 py-0.5 text-xs font-mono text-blue-600 dark:text-blue-400 border border-slate-200 dark:border-slate-700 rounded hover:border-blue-500"
                >
                  #{f}
                </button>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

