import { arfcnToFrequency } from '../engine/decoders';
import { lookupPlmn } from '../engine/mccMncDb';
import type { ForensicsReport, PacketInspectRequest } from '../engine/types';

interface CellTowersViewProps {
  report: ForensicsReport;
  onInspectPacket: (req: PacketInspectRequest) => void;
}

export function CellTowersView({ report, onInspectPacket }: CellTowersViewProps) {
  const rfChartPoints = report.rfMeasurements.slice(0, 80);

  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          Cell Towers, System Info (SI 1–6), RF Telemetry & GPRS
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          PLMN carrier attribution, ARFCN carrier frequencies (3GPP TS 45.005), SI 1–6 parameters (T3212, CRO, neighbors), SACCH RxLev/RxQual measurements, and GPRS GMM/SM signaling.
        </p>
      </div>

      {/* Cell Towers Table */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Observed Base Station Identities
          </h3>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {report.cellTowers.length} unique cell(s)
          </span>
        </div>

        {report.cellTowers.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No cell broadcast or Location Area Identification records extracted.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4">PLMN (MCC-MNC)</th>
                  <th className="py-2.5 px-4">Operator & Country</th>
                  <th className="py-2.5 px-4">LAC</th>
                  <th className="py-2.5 px-4">Cell ID (CI)</th>
                  <th className="py-2.5 px-4 text-right">ARFCN</th>
                  <th className="py-2.5 px-4">RF Band & Carrier</th>
                  <th className="py-2.5 px-4 text-right">Frames</th>
                  <th className="py-2.5 px-4 text-right">Packets</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {report.cellTowers.map((t, idx) => {
                  const isTestPlmn = t.mcc === '001' && (t.mnc === '01' || t.mnc === '001');
                  const isSuspiciousLac =
                    t.lac.includes('0x0000') ||
                    t.lac.includes('0x0001') ||
                    t.lac.includes('0xFFFE') ||
                    t.lac.includes('0xFFFF');
                  const freq = arfcnToFrequency(t.arfcn);
                  const plmn = lookupPlmn(t.mcc, t.mnc);
                  return (
                    <tr
                      key={`${t.mcc}-${t.mnc}-${t.lac}-${t.cellId}-${idx}`}
                      onClick={() =>
                        onInspectPacket({
                          frame: t.firstSeenFrame,
                          title: `Cell Tower Broadcast: MCC ${t.mcc} / MNC ${t.mnc}${plmn ? ` (${plmn.operator})` : ''}`,
                          subtitle: `LAC ${t.lac} · CI ${t.cellId} · ARFCN ${t.arfcn}${freq.valid ? ` (${freq.downlinkMhz} MHz DL)` : ''}`,
                          severity: isTestPlmn ? 'CRITICAL' : isSuspiciousLac ? 'MEDIUM' : 'OK',
                          findingSummary: [
                            { label: 'PLMN (MCC / MNC)', value: `${t.mcc}-${t.mnc}` },
                            { label: 'Resolved Carrier', value: plmn ? `${plmn.operator} (${plmn.country})` : 'Unknown Operator' },
                            { label: 'Location Area Code (LAC)', value: t.lac },
                            { label: 'Cell Identity (CI)', value: t.cellId },
                            { label: 'ARFCN', value: t.arfcn },
                            {
                              label: 'RF Carrier (3GPP TS 45.005)',
                              value: freq.valid
                                ? `${freq.band} · DL ${freq.downlinkMhz} MHz / UL ${freq.uplinkMhz} MHz`
                                : 'Unresolved ARFCN',
                            },
                            { label: 'Observed Frames', value: `#${t.firstSeenFrame} .. #${t.lastSeenFrame} (${t.packetCount} pkts)` },
                          ],
                        })
                      }
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                    >
                      <td className={`py-3 px-4 font-mono tabular-nums whitespace-nowrap ${isTestPlmn ? 'text-red-700 dark:text-red-400 font-semibold' : 'text-slate-900 dark:text-slate-100'}`}>
                        {t.mcc}-{t.mnc}
                      </td>
                      <td className="py-3 px-4 text-xs">
                        {plmn ? (
                          <div>
                            <span className={`font-medium ${isTestPlmn ? 'text-red-700 dark:text-red-400' : 'text-slate-900 dark:text-slate-100'}`}>
                              {plmn.operator}
                            </span>
                            <span className="text-slate-500 dark:text-slate-400 ml-1.5">
                              {plmn.country}
                            </span>
                          </div>
                        ) : (
                          <span className="text-slate-400">Unlisted PLMN</span>
                        )}
                      </td>
                      <td className={`py-3 px-4 font-mono tabular-nums ${isSuspiciousLac ? 'text-amber-700 dark:text-amber-400 font-semibold' : 'text-slate-900 dark:text-slate-100'}`}>
                        {t.lac}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {t.cellId}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {t.arfcn}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {freq.valid ? (
                          <>
                            <span className="font-medium text-slate-900 dark:text-slate-100">
                              {freq.downlinkMhz} MHz DL
                            </span>
                            <span className="text-slate-400 mx-1">·</span>
                            <span>{freq.uplinkMhz} UL</span>
                            <span className="text-slate-400 mx-1">·</span>
                            <span className="text-slate-500 dark:text-slate-400">{freq.band}</span>
                          </>
                        ) : (
                          '-'
                        )}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                        #{t.firstSeenFrame}..#{t.lastSeenFrame}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                        {t.packetCount}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* System Information (SI 1-6) Parameters & Neighbor Lists */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              System Information (SI 1–6) RF Parameters & Neighbor Cells
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Cell Allocation (SI1), Neighbor ARFCN Lists (SI2/SI5), Periodic LU Timer T3212 & Cell Reselect Offset CRO (SI3/SI4)
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {report.systemInfoProfiles.length} carrier(s)
          </span>
        </div>

        {report.systemInfoProfiles.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No System Information 1–6 broadcast blocks decoded.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4">ARFCN</th>
                  <th className="py-2.5 px-4">SI Blocks Seen</th>
                  <th className="py-2.5 px-4">T3212 Timer</th>
                  <th className="py-2.5 px-4">Reselect Offset (CRO)</th>
                  <th className="py-2.5 px-4">RLT / ATT</th>
                  <th className="py-2.5 px-4">Cell Allocation (SI1)</th>
                  <th className="py-2.5 px-4">Neighbor ARFCNs (SI2/5)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono tabular-nums">
                {report.systemInfoProfiles.map((si) => {
                  const lowT3212 = si.t3212Minutes !== null && si.t3212Minutes > 0 && si.t3212Minutes <= 6;
                  const highCro = si.croDb !== null && si.croDb >= 20;
                  return (
                    <tr
                      key={si.arfcn}
                      onClick={() =>
                        onInspectPacket({
                          frame: si.firstFrame,
                          title: `System Information Profile · ARFCN ${si.arfcn}`,
                          subtitle: `Blocks: ${si.siTypesSeen.join(', ')}`,
                          severity: highCro ? 'HIGH' : lowT3212 ? 'MEDIUM' : 'OK',
                          findingSummary: [
                            { label: 'ARFCN', value: si.arfcn },
                            { label: 'SI Types Observed', value: si.siTypesSeen.join(', ') },
                            { label: 'T3212 Periodic LU Timer', value: si.t3212Minutes !== null ? `${si.t3212Minutes} min` : '-' },
                            { label: 'Cell Reselect Offset (CRO)', value: si.croDb !== null ? `+${si.croDb} dB` : '-' },
                            { label: 'Cell Allocation (SI1)', value: si.cellAllocationArfcns.join(', ') || '-' },
                            { label: 'Neighbor Cells (SI2/SI5)', value: si.neighborArfcns.join(', ') || '-' },
                          ],
                        })
                      }
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                    >
                      <td className="py-3 px-4 font-semibold text-slate-900 dark:text-slate-100">
                        ARFCN {si.arfcn}
                      </td>
                      <td className="py-3 px-4 text-slate-700 dark:text-slate-300">
                        {si.siTypesSeen.join(', ')}
                      </td>
                      <td className={`py-3 px-4 ${lowT3212 ? 'text-amber-700 dark:text-amber-400 font-semibold' : 'text-slate-700 dark:text-slate-300'}`}>
                        {si.t3212Minutes === null ? '-' : si.t3212Minutes === 0 ? 'Disabled' : `${si.t3212Minutes} min`}
                        {lowT3212 && ' (Aggressive)'}
                      </td>
                      <td className={`py-3 px-4 ${highCro ? 'text-red-700 dark:text-red-400 font-semibold' : 'text-slate-700 dark:text-slate-300'}`}>
                        {si.croDb === null ? '-' : `+${si.croDb} dB`}
                        {highCro && ' (Hijack Risk)'}
                      </td>
                      <td className="py-3 px-4 text-slate-600 dark:text-slate-400">
                        {si.radioLinkTimeout !== null ? `${si.radioLinkTimeout} blk` : '-'} · ATT {si.attAllowed === null ? '-' : si.attAllowed ? 'ON' : 'OFF'}
                      </td>
                      <td className="py-3 px-4 text-slate-700 dark:text-slate-300">
                        {si.cellAllocationArfcns.length > 0 ? si.cellAllocationArfcns.join(', ') : '-'}
                      </td>
                      <td className="py-3 px-4 text-slate-700 dark:text-slate-300">
                        {si.neighborArfcns.length > 0 ? si.neighborArfcns.join(', ') : '-'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* SACCH RF Measurement Reports (RxLev / RxQual) */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              SACCH RF Measurement Reports (RxLev dBm & RxQual BER)
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Handset-reported serving cell signal strength (RxLev: -110 to -47 dBm) and bit error quality (RxQual: 0 best to 7 worst)
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {report.rfMeasurementTotal.toLocaleString()} report(s)
          </span>
        </div>

        {report.rfMeasurements.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No SACCH RR Measurement Report (0x15) frames captured.
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {/* Inline RxLev Trend Chart */}
            {rfChartPoints.length >= 2 && (
              <div className="p-4 bg-slate-50/50 dark:bg-slate-950/50">
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mb-2">
                  Serving Cell RxLev Full Trend (dBm) — first {rfChartPoints.length} reports
                </div>
                <svg viewBox="0 0 720 120" className="w-full h-28">
                  {[-50, -70, -90, -110].map((dbm) => {
                    const y = 10 + ((dbm - -47) / (-110 - -47)) * 95;
                    return (
                      <g key={dbm}>
                        <line x1="42" y1={y} x2="710" y2={y} stroke="currentColor" className="text-slate-200 dark:text-slate-800" strokeDasharray="3 3" />
                        <text x="36" y={y + 3} textAnchor="end" className="fill-slate-400 text-[9px] font-mono">
                          {dbm}
                        </text>
                      </g>
                    );
                  })}
                  <polyline
                    fill="none"
                    stroke="#0f766e"
                    strokeWidth="2"
                    points={rfChartPoints
                      .map((m, idx) => {
                        const x = 44 + (idx / Math.max(1, rfChartPoints.length - 1)) * 662;
                        const clamped = Math.max(-110, Math.min(-47, m.rxlevFullDbm));
                        const y = 10 + ((clamped - -47) / (-110 - -47)) * 95;
                        return `${x.toFixed(1)},${y.toFixed(1)}`;
                      })
                      .join(' ')}
                  />
                </svg>
              </div>
            )}

            <div className="overflow-x-auto max-h-72 overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2 px-4 text-right">Frame</th>
                    <th className="py-2 px-4">Time (UTC)</th>
                    <th className="py-2 px-4">ARFCN / TS</th>
                    <th className="py-2 px-4">RxLev Full / Sub</th>
                    <th className="py-2 px-4">RxQual Full / Sub</th>
                    <th className="py-2 px-4">DTX</th>
                    <th className="py-2 px-4 text-right">Neighbors</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono tabular-nums">
                  {report.rfMeasurements.slice(0, 50).map((m, idx) => (
                    <tr
                      key={`${m.frame}-${idx}`}
                      onClick={() =>
                        onInspectPacket({
                          frame: m.frame,
                          title: `SACCH RR Measurement Report · ${m.rxlevFullDbm} dBm`,
                          subtitle: `ARFCN ${m.arfcn} TS ${m.timeslot} · RxQual ${m.rxqualFull}`,
                          findingSummary: [
                            { label: 'RxLev Full / Sub', value: `${m.rxlevFullDbm} dBm / ${m.rxlevSubDbm} dBm` },
                            { label: 'RxQual Full / Sub', value: `${m.rxqualFull} / ${m.rxqualSub}` },
                            { label: 'DTX Used', value: m.dtxUsed ? 'Yes' : 'No' },
                            { label: 'Neighbor Cells Reported', value: String(m.neighborCount) },
                          ],
                        })
                      }
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                    >
                      <td className="py-2 px-4 text-right text-blue-600 dark:text-blue-400">#{m.frame}</td>
                      <td className="py-2 px-4 text-slate-500 dark:text-slate-400 whitespace-nowrap">{m.timestamp}</td>
                      <td className="py-2 px-4 text-slate-800 dark:text-slate-200">ARFCN {m.arfcn} / TS {m.timeslot}</td>
                      <td className="py-2 px-4 font-semibold text-slate-900 dark:text-slate-100">
                        {m.rxlevFullDbm} dBm / {m.rxlevSubDbm} dBm
                      </td>
                      <td className={`py-2 px-4 ${m.rxqualFull >= 5 ? 'text-red-600 dark:text-red-400 font-semibold' : 'text-slate-700 dark:text-slate-300'}`}>
                        {m.rxqualFull} / {m.rxqualSub}
                      </td>
                      <td className="py-2 px-4 text-slate-600 dark:text-slate-400">{m.dtxUsed ? 'ON' : 'OFF'}</td>
                      <td className="py-2 px-4 text-right text-slate-700 dark:text-slate-300">{m.neighborCount}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* GPRS Mobility Management & Session Management */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              GPRS Mobility Management (GMM) & Session Management (SM)
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Packet-switched Attach, Routing Area Updates (RAU), Identity Responses, and PDP Context signaling (3GPP TS 24.008)
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {report.gmmEvents.length} event(s)
          </span>
        </div>

        {report.gmmEvents.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No GPRS GMM (PD 0x08) or SM (PD 0x0A) frames observed.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right">Frame</th>
                  <th className="py-2.5 px-4">Timestamp</th>
                  <th className="py-2.5 px-4">Protocol</th>
                  <th className="py-2.5 px-4">Message</th>
                  <th className="py-2.5 px-4">Identity</th>
                  <th className="py-2.5 px-4">Routing Area (RAI)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono tabular-nums">
                {report.gmmEvents.slice(0, 100).map((g, idx) => (
                  <tr
                    key={`${g.frame}-${idx}`}
                    onClick={() =>
                      onInspectPacket({
                        frame: g.frame,
                        title: `GPRS ${g.protocol}: ${g.messageType}`,
                        subtitle: `${g.direction} · ${g.channel}`,
                        findingSummary: [
                          { label: 'Protocol', value: g.protocol },
                          { label: 'Message', value: g.messageType },
                          { label: 'Identity', value: g.identity },
                          { label: 'Routing Area Identity', value: g.rai },
                          { label: 'Channel', value: g.channel },
                        ],
                      })
                    }
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-2.5 px-4 text-right text-blue-600 dark:text-blue-400">#{g.frame}</td>
                    <td className="py-2.5 px-4 text-slate-500 dark:text-slate-400 whitespace-nowrap">{g.timestamp}</td>
                    <td className="py-2.5 px-4 font-semibold text-slate-800 dark:text-slate-200">{g.protocol}</td>
                    <td className="py-2.5 px-4 font-sans font-medium text-slate-900 dark:text-slate-100">{g.messageType}</td>
                    <td className="py-2.5 px-4 text-slate-700 dark:text-slate-300">{g.identity}</td>
                    <td className="py-2.5 px-4 text-slate-600 dark:text-slate-400">{g.rai}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Chronological LAC Transitions */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Chronological LAC & Cell ID Observations
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Highlights sequential LAC shifts used to detect rogue BTS location spoofing
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {report.lacTimeline.length} event(s)
          </span>
        </div>

        {report.lacTimeline.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No LAC events recorded.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 text-right">Frame</th>
                  <th className="py-2.5 px-4">Timestamp (UTC)</th>
                  <th className="py-2.5 px-4">LAC</th>
                  <th className="py-2.5 px-4">Cell ID</th>
                  <th className="py-2.5 px-4 text-right">ARFCN</th>
                  <th className="py-2.5 px-4">Transition</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {report.lacTimeline.map((ev, idx) => {
                  const prev = idx > 0 ? report.lacTimeline[idx - 1] : null;
                  const shifted = prev !== null && prev.lac !== ev.lac;
                  return (
                    <tr
                      key={`${ev.frame}-${idx}`}
                      onClick={() =>
                        onInspectPacket({
                          frame: ev.frame,
                          title: shifted ? `LAC Shift Detected: ${prev?.lac} -> ${ev.lac}` : `Cell Broadcast LAC ${ev.lac}`,
                          subtitle: `CI ${ev.cellId} · ARFCN ${ev.arfcn} · ${ev.timestamp}`,
                          severity: shifted ? 'MEDIUM' : 'OK',
                          findingSummary: [
                            { label: 'Frame', value: `#${ev.frame}` },
                            { label: 'LAC', value: ev.lac },
                            { label: 'Cell ID', value: ev.cellId },
                            { label: 'ARFCN', value: ev.arfcn },
                            { label: 'Transition', value: shifted ? `Shifted from ${prev?.lac}` : 'Steady' },
                          ],
                        })
                      }
                      className={`cursor-pointer ${
                        shifted
                          ? 'bg-amber-50/50 dark:bg-amber-950/20 hover:bg-amber-50 dark:hover:bg-amber-950/30'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                        #{ev.frame}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {ev.timestamp}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {ev.lac}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {ev.cellId}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {ev.arfcn}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs">
                        {shifted ? (
                          <span className="text-amber-700 dark:text-amber-400 font-medium">
                            LAC SHIFT from {prev.lac}
                          </span>
                        ) : (
                          <span className="text-slate-400">Steady</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

