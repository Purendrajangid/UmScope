import React, { useMemo, useState } from 'react';
import { Search, ChevronLeft, ChevronRight, Layers } from 'lucide-react';
import type { ForensicsReport, PacketDetailRecord } from '../engine/types';

interface PacketExplorerViewProps {
  report: ForensicsReport;
  onInspectFrame: (frameNumber: string) => void;
}

const LAYER_FILTERS: Array<PacketDetailRecord['protocolLayer'] | 'ALL'> = [
  'ALL',
  'RR',
  'MM',
  'CC',
  'SMS',
  'BCCH',
  'OTHER',
];

function formatHexPreview(hex: string, maxBytes = 12): string {
  if (!hex) return '-';
  const clean = hex.slice(0, maxBytes * 2);
  const pairs: string[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    pairs.push(clean.slice(i, i + 2));
  }
  return pairs.join(' ') + (hex.length > maxBytes * 2 ? ' ...' : '');
}

export const PacketExplorerView: React.FC<PacketExplorerViewProps> = ({
  report,
  onInspectFrame,
}) => {
  const [query, setQuery] = useState('');
  const [layerFilter, setLayerFilter] = useState<PacketDetailRecord['protocolLayer'] | 'ALL'>('ALL');
  const [dirFilter, setDirFilter] = useState<'ALL' | 'UL' | 'DL'>('ALL');
  const [page, setPage] = useState(0);
  const pageSize = 100;

  const allPackets = useMemo(() => {
    return Object.values(report.packetsByFrame).sort(
      (a, b) => (Number(a.frameNumber) || 0) - (Number(b.frameNumber) || 0)
    );
  }, [report.packetsByFrame]);

  const layerCounts = useMemo(() => {
    const counts: Record<string, number> = { ALL: allPackets.length };
    for (const p of allPackets) {
      counts[p.protocolLayer] = (counts[p.protocolLayer] ?? 0) + 1;
    }
    return counts;
  }, [allPackets]);

  const filtered = useMemo(() => {
    const rawQ = query.trim().toLowerCase();
    const hexQ = rawQ.replace(/^0x/i, '').replace(/[\s:-]/g, '').toUpperCase();
    const isHexLike = hexQ.length >= 2 && /^[0-9A-F]+$/.test(hexQ);

    return allPackets.filter((p) => {
      if (layerFilter !== 'ALL' && p.protocolLayer !== layerFilter) return false;
      if (dirFilter === 'UL' && !p.direction.startsWith('Uplink')) return false;
      if (dirFilter === 'DL' && !p.direction.startsWith('Downlink')) return false;
      if (!rawQ) return true;

      if (p.frameNumber === rawQ || `#${p.frameNumber}` === rawQ) return true;
      if (p.messageLabel.toLowerCase().includes(rawQ)) return true;
      if (p.channel.toLowerCase().includes(rawQ)) return true;
      if (p.protocolLayer.toLowerCase().includes(rawQ)) return true;

      if (isHexLike) {
        if (p.l3Hex.includes(hexQ) || p.rawFrameHex.includes(hexQ) || p.gsmtapHex.includes(hexQ)) {
          return true;
        }
      }

      for (const layer of p.layers) {
        if (layer.summary.toLowerCase().includes(rawQ)) return true;
        for (const f of layer.fields) {
          if (f.name.toLowerCase().includes(rawQ) || f.value.toLowerCase().includes(rawQ)) {
            return true;
          }
        }
      }
      return false;
    });
  }, [allPackets, query, layerFilter, dirFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages - 1);
  const pageRows = filtered.slice(safePage * pageSize, (safePage + 1) * pageSize);

  return (
    <div className="space-y-4">
      {/* Filter Toolbar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-3.5 space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[260px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(0);
              }}
              placeholder="Search frame #, message, IMSI, phone, ARFCN, or raw hex (e.g. 06 35 or 2b 2b)..."
              className="w-full pl-9 pr-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100 placeholder:text-slate-400"
            />
          </div>

          <div className="flex items-center gap-1 border border-slate-200 dark:border-slate-800 rounded p-0.5 bg-slate-50 dark:bg-slate-950">
            {(['ALL', 'UL', 'DL'] as const).map((d) => (
              <button
                key={d}
                type="button"
                onClick={() => {
                  setDirFilter(d);
                  setPage(0);
                }}
                className={`px-2.5 py-1 text-[11px] font-medium rounded whitespace-nowrap shrink-0 ${
                  dirFilter === d
                    ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {d === 'ALL' ? 'All Dir' : d === 'UL' ? 'Uplink (MS→BTS)' : 'Downlink (BTS→MS)'}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1">
            {LAYER_FILTERS.map((lf) => (
              <button
                key={lf}
                type="button"
                onClick={() => {
                  setLayerFilter(lf);
                  setPage(0);
                }}
                className={`px-2.5 py-1 text-[11px] font-mono rounded border whitespace-nowrap shrink-0 transition-colors ${
                  layerFilter === lf
                    ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 border-slate-900 dark:border-slate-100'
                    : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800 hover:border-slate-400'
                }`}
              >
                {lf} ({layerCounts[lf] ?? 0})
              </button>
            ))}
          </div>
          <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
            Showing {filtered.length.toLocaleString()} of {allPackets.length.toLocaleString()} indexed frames
          </div>
        </div>
      </div>

      {/* Packet Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
        {pageRows.length === 0 ? (
          <div className="p-10 text-center">
            <Layers className="w-7 h-7 text-slate-400 mx-auto mb-2" />
            <div className="text-sm font-medium text-slate-800 dark:text-slate-200">
              No dissected packets match your filter
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Try clearing your search query or switching to the ALL protocol layer filter.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-3 py-2 font-semibold">Frame</th>
                  <th className="px-3 py-2 font-semibold">Time (UTC)</th>
                  <th className="px-3 py-2 font-semibold">Dir</th>
                  <th className="px-3 py-2 font-semibold">Layer</th>
                  <th className="px-3 py-2 font-semibold">Channel</th>
                  <th className="px-3 py-2 font-semibold">Bytes</th>
                  <th className="px-3 py-2 font-semibold">Info / Dissected Message</th>
                  <th className="px-3 py-2 font-semibold">L3 Hex Preview</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono tabular-nums">
                {pageRows.map((p) => {
                  const isUl = p.direction.startsWith('Uplink');
                  const isDl = p.direction.startsWith('Downlink');
                  return (
                    <tr
                      key={p.frameNumber}
                      onClick={() => onInspectFrame(p.frameNumber)}
                      className="hover:bg-blue-50/50 dark:hover:bg-slate-800/60 cursor-pointer transition-colors"
                    >
                      <td className="px-3 py-2 text-blue-600 dark:text-blue-400 font-semibold whitespace-nowrap">
                        #{p.frameNumber}
                      </td>
                      <td className="px-3 py-2 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {p.timestamp.split(' ')[1] || p.timestamp}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <span
                          className={`text-[11px] font-semibold ${
                            isUl
                              ? 'text-blue-600 dark:text-blue-400'
                              : isDl
                                ? 'text-teal-700 dark:text-teal-400'
                                : 'text-slate-400'
                          }`}
                        >
                          {isUl ? 'UL ↑' : isDl ? 'DL ↓' : '—'}
                        </span>
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <span className="px-1.5 py-0.5 text-[10px] border border-slate-200 dark:border-slate-700 rounded bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                          {p.protocolLayer}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                        {p.channel}
                      </td>
                      <td className="px-3 py-2 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {p.capturedBytes || '-'}
                      </td>
                      <td className="px-3 py-2 font-sans font-medium text-slate-900 dark:text-slate-100 max-w-[320px] truncate">
                        {p.messageLabel}
                      </td>
                      <td className="px-3 py-2 text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatHexPreview(p.l3Hex || p.rawFrameHex, 10)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Footer */}
        {totalPages > 1 && (
          <div className="px-4 py-2.5 bg-slate-50 dark:bg-slate-950 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
            <span className="font-mono text-slate-500 dark:text-slate-400">
              Page {safePage + 1} of {totalPages}
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={safePage === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="px-2.5 py-1 border border-slate-300 dark:border-slate-700 rounded disabled:opacity-40 text-slate-700 dark:text-slate-300 flex items-center gap-1"
              >
                <ChevronLeft className="w-3.5 h-3.5" /> Prev
              </button>
              <button
                type="button"
                disabled={safePage >= totalPages - 1}
                onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                className="px-2.5 py-1 border border-slate-300 dark:border-slate-700 rounded disabled:opacity-40 text-slate-700 dark:text-slate-300 flex items-center gap-1"
              >
                Next <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
