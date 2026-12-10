import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { lookupImsiPlmn } from '../engine/mccMncDb';
import type { ForensicsReport, PacketInspectRequest } from '../engine/types';

interface SubscribersViewProps {
  report: ForensicsReport;
  onInspectPacket: (req: PacketInspectRequest) => void;
}

export function SubscribersView({ report, onInspectPacket }: SubscribersViewProps) {
  const [query, setQuery] = useState('');
  const q = query.trim().toLowerCase();

  const tmsiLookup = useMemo(
    () => new Map(report.tmsiMappings.map((m) => [m.tmsi, m])),
    [report.tmsiMappings]
  );

  const filteredImsis = useMemo(
    () =>
      report.imsis.filter((r) => {
        if (!q) return true;
        const plmn = lookupImsiPlmn(r.imsi);
        return (
          r.imsi.toLowerCase().includes(q) ||
          (plmn?.operator.toLowerCase().includes(q) ?? false) ||
          (plmn?.country.toLowerCase().includes(q) ?? false)
        );
      }),
    [report.imsis, q]
  );

  const filteredImeis = useMemo(
    () =>
      report.imeis.filter(
        (r) =>
          !q ||
          r.value.toLowerCase().includes(q) ||
          r.tac.includes(q) ||
          r.vendor.toLowerCase().includes(q)
      ),
    [report.imeis, q]
  );

  const filteredTmsis = useMemo(
    () =>
      report.tmsis.filter((r) => {
        if (!q) return true;
        const m = tmsiLookup.get(r.tmsi);
        return (
          r.tmsi.toLowerCase().includes(q) ||
          (m?.imsi.toLowerCase().includes(q) ?? false) ||
          (m?.sourceMessage.toLowerCase().includes(q) ?? false)
        );
      }),
    [report.tmsis, tmsiLookup, q]
  );

  return (
    <div className="space-y-8">
      {/* Search Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Subscriber & Hardware Identification
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Unique IMSIs, IMEI/IMEISV hardware TAC resolution, and TMSI reallocation correlation.
          </p>
        </div>
        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search IMSI, IMEI, vendor, TMSI..."
            aria-label="Search subscribers"
            className="pl-9 pr-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-300 w-72"
          />
        </div>
      </div>

      {/* TMSI <-> IMSI Correlations */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              TMSIs & Permanent IMSI Correlations
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Correlated across Location Updating Accept, TMSI Reallocation Command, and Identity Response frames
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {filteredTmsis.length} TMSI(s)
          </span>
        </div>

        {filteredTmsis.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No TMSIs observed in this capture.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4">TMSI</th>
                  <th className="py-2.5 px-4">Correlated IMSI</th>
                  <th className="py-2.5 px-4">Correlation Source</th>
                  <th className="py-2.5 px-4">Confidence</th>
                  <th className="py-2.5 px-4 text-right">Frames</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredTmsis.map((t) => {
                  const mapping = tmsiLookup.get(t.tmsi);
                  return (
                    <tr
                      key={t.tmsi}
                      onClick={() =>
                        onInspectPacket({
                          frame: mapping?.frame ?? t.firstFrame,
                          title: `TMSI Discovery: ${t.tmsi}`,
                          subtitle: mapping ? `Correlated to IMSI ${mapping.imsi}` : 'Unmapped temporary identity',
                          findingSummary: [
                            { label: 'TMSI', value: t.tmsi },
                            { label: 'Correlated IMSI', value: mapping?.imsi ?? 'Unmapped' },
                            { label: 'Correlation Source', value: mapping?.sourceMessage ?? '-' },
                            { label: 'Frames Seen', value: `#${t.firstFrame} .. #${t.lastFrame} (${t.count}x)` },
                          ],
                        })
                      }
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                    >
                      <td className="py-3 px-4 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                        {t.tmsi}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {mapping ? mapping.imsi : <span className="text-slate-400">Unmapped</span>}
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-400">
                        {mapping ? mapping.sourceMessage : '-'}
                      </td>
                      <td className="py-3 px-4 font-mono text-xs">
                        {mapping ? (
                          <span
                            className={
                              mapping.confidence === 'HIGH'
                                ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                                : 'text-amber-700 dark:text-amber-400 font-medium'
                            }
                          >
                            {mapping.confidence}
                          </span>
                        ) : (
                          <span className="text-slate-400">-</span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                        #{t.firstFrame}..#{t.lastFrame} ({t.count}x)
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* IMEI / IMEISV Hardware Table */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Hardware Identifiers (IMEI / IMEISV & 8-Digit TAC Vendor Lookup)
            </h3>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {filteredImeis.length} device(s)
          </span>
        </div>

        {filteredImeis.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No IMEI or IMEISV records extracted.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4">IMEI / IMEISV</th>
                  <th className="py-2.5 px-4">Type</th>
                  <th className="py-2.5 px-4">8-Digit TAC</th>
                  <th className="py-2.5 px-4">Vendor / Device Model</th>
                  <th className="py-2.5 px-4 text-right">First Frame</th>
                  <th className="py-2.5 px-4 text-right">Count</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredImeis.map((dev) => (
                  <tr
                    key={dev.value}
                    onClick={() =>
                      onInspectPacket({
                        frame: dev.firstFrame,
                        title: `${dev.type} Discovery: ${dev.value}`,
                        subtitle: `${dev.vendor} (TAC ${dev.tac})`,
                        findingSummary: [
                          { label: dev.type, value: dev.value },
                          { label: '8-Digit TAC', value: dev.tac },
                          { label: 'Identified Vendor', value: dev.vendor },
                          { label: 'First Frame', value: `#${dev.firstFrame} (${dev.count}x)` },
                        ],
                      })
                    }
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-3 px-4 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                      {dev.value}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-600 dark:text-slate-400">
                      {dev.type}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300">
                      {dev.tac}
                    </td>
                    <td className="py-3 px-4 text-slate-900 dark:text-slate-100">{dev.vendor}</td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                      #{dev.firstFrame}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                      {dev.count}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Unique IMSIs */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Unique Permanent IMSIs</h3>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {filteredImsis.length} IMSI(s)
          </span>
        </div>

        {filteredImsis.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No permanent IMSIs exposed in cleartext signaling.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4">IMSI (E.212)</th>
                  <th className="py-2.5 px-4">Home Network / Country</th>
                  <th className="py-2.5 px-4">MCC / MNC</th>
                  <th className="py-2.5 px-4 text-right">First Frame</th>
                  <th className="py-2.5 px-4 text-right">Last Frame</th>
                  <th className="py-2.5 px-4 text-right">Occurrences</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredImsis.map((rec) => {
                  const plmn = lookupImsiPlmn(rec.imsi);
                  return (
                    <tr
                      key={rec.imsi}
                      onClick={() =>
                        onInspectPacket({
                          frame: rec.firstFrame,
                          title: `IMSI Discovery: ${rec.imsi}`,
                          subtitle: plmn
                            ? `${plmn.operator} (${plmn.country}) · MCC ${plmn.mcc} / MNC ${plmn.mnc}`
                            : `MCC ${rec.imsi.slice(0, 3)} / MNC ${rec.imsi.slice(3, 5)}`,
                          findingSummary: [
                            { label: 'IMSI (E.212)', value: rec.imsi },
                            { label: 'Home Carrier', value: plmn ? `${plmn.operator} (${plmn.country})` : 'Unlisted PLMN' },
                            { label: 'MCC / MNC', value: plmn ? `${plmn.mcc} / ${plmn.mnc}` : `${rec.imsi.slice(0, 3)} / ${rec.imsi.slice(3, 5)}` },
                            { label: 'First / Last Frame', value: `#${rec.firstFrame} .. #${rec.lastFrame}` },
                            { label: 'Occurrences', value: String(rec.count) },
                          ],
                        })
                      }
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer"
                    >
                      <td className="py-3 px-4 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                        {rec.imsi}
                      </td>
                      <td className="py-3 px-4 text-xs">
                        {plmn ? (
                          <div>
                            <span className="font-medium text-slate-900 dark:text-slate-100">{plmn.operator}</span>
                            <span className="text-slate-500 dark:text-slate-400 ml-1.5">{plmn.country}</span>
                          </div>
                        ) : (
                          <span className="text-slate-400">Unknown Carrier</span>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                        {plmn ? `${plmn.mcc}-${plmn.mnc}` : `${rec.imsi.slice(0, 3)}-${rec.imsi.slice(3, 5)}`}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                        #{rec.firstFrame}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                        #{rec.lastFrame}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 dark:text-slate-400">
                        {rec.count}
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
