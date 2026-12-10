import { useEffect, useMemo, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, X } from 'lucide-react';
import type { ForensicsReport, PacketInspectRequest } from '../engine/types';
import { formatHexAsciiDump, formatPacketAsText } from '../engine/textFormatters';
import { severityTextClass } from './OverviewView';

interface PacketInspectorDrawerProps {
  request: PacketInspectRequest | null;
  report: ForensicsReport;
  onClose: () => void;
}

export function PacketInspectorDrawer({
  request,
  report,
  onClose,
}: PacketInspectorDrawerProps) {
  const [activeFrame, setActiveFrame] = useState<string>('');
  const [activeTab, setActiveTab] = useState<'layers' | 'hex' | 'text'>('layers');
  const [hexScope, setHexScope] = useState<'frame' | 'gsmtap' | 'l3'>('frame');
  const [collapsedLayers, setCollapsedLayers] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    if (request) {
      setActiveFrame(request.frame);
      setActiveTab('layers');
      setCollapsedLayers({});
      setCopiedKey(null);
    }
  }, [request]);

  useEffect(() => {
    if (!request) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [request, onClose]);

  const allFrameKeys = useMemo(() => {
    return Object.keys(report.packetsByFrame).sort((a, b) => (Number(a) || 0) - (Number(b) || 0));
  }, [report.packetsByFrame]);

  const packet = activeFrame ? report.packetsByFrame[activeFrame] : undefined;

  const currentIdx = allFrameKeys.indexOf(activeFrame);
  const prevFrame = currentIdx > 0 ? allFrameKeys[currentIdx - 1] : null;
  const nextFrame =
    currentIdx >= 0 && currentIdx < allFrameKeys.length - 1 ? allFrameKeys[currentIdx + 1] : null;

  const relatedFrames = useMemo(() => {
    if (!request?.relatedFrames || request.relatedFrames.length <= 1) return [];
    return request.relatedFrames.filter((f) => Boolean(report.packetsByFrame[f]));
  }, [request, report.packetsByFrame]);

  const activeHexString = useMemo(() => {
    if (!packet) return '';
    if (hexScope === 'l3') return packet.l3Hex || packet.gsmtapHex || packet.rawFrameHex;
    if (hexScope === 'gsmtap') return packet.gsmtapHex || packet.rawFrameHex;
    return packet.rawFrameHex || packet.gsmtapHex || packet.l3Hex;
  }, [packet, hexScope]);

  const hexDump = useMemo(() => formatHexAsciiDump(activeHexString), [activeHexString]);

  const fullTextDossier = useMemo(() => {
    if (!packet) {
      return request?.textDossier || 'Packet frame data is not available for this aggregate alert.';
    }
    const base = formatPacketAsText(packet, request?.title, request?.findingSummary);
    if (request?.textDossier && activeFrame === request.frame) {
      return `${request.textDossier}\n\n${base}`;
    }
    return base;
  }, [packet, request, activeFrame]);

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Fallback ignored gracefully in restricted iframe contexts
    }
  };

  if (!request) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label={`Full packet details for frame ${activeFrame}`}
    >
      {/* Backdrop */}
      <button
        type="button"
        aria-label="Close packet inspector"
        onClick={onClose}
        className="flex-1 bg-slate-950/45 backdrop-blur-[1px] cursor-default"
      />

      {/* Slide-Over Panel */}
      <div className="w-full max-w-3xl h-full bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 flex flex-col shadow-2xl">
        {/* Top Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between gap-4 shrink-0">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-500 dark:text-slate-400">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                Frame #{activeFrame || '-'}
              </span>
              {packet && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>{packet.protocolLayer}</span>
                  <span aria-hidden="true">·</span>
                  <span>{packet.direction}</span>
                  {packet.capturedBytes > 0 && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span>{packet.capturedBytes} bytes</span>
                    </>
                  )}
                </>
              )}
              {request.severity && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className={severityTextClass(request.severity)}>{request.severity}</span>
                </>
              )}
            </div>
            <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
              {request.title}
            </h2>
            {(request.subtitle || packet) && (
              <p className="mt-0.5 text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
                {packet ? `${packet.messageLabel} · ${packet.channel} · ${packet.timestamp}` : request.subtitle}
              </p>
            )}
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              disabled={!prevFrame}
              onClick={() => prevFrame && setActiveFrame(prevFrame)}
              className="px-2.5 py-1.5 text-xs font-mono border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-40 whitespace-nowrap shrink-0"
              title="Previous captured frame"
            >
              Prev
            </button>
            <button
              type="button"
              disabled={!nextFrame}
              onClick={() => nextFrame && setActiveFrame(nextFrame)}
              className="px-2.5 py-1.5 text-xs font-mono border border-slate-200 dark:border-slate-700 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-40 whitespace-nowrap shrink-0"
              title="Next captured frame"
            >
              Next
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close inspector"
              className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 rounded hover:bg-slate-100 dark:hover:bg-slate-800 ml-1"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Related Frames Switcher (for multi-frame Call Setup -> Alerting -> Connect -> Disconnect) */}
        {relatedFrames.length > 1 && (
          <div className="px-6 py-2.5 bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2 overflow-x-auto shrink-0">
            <span className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
              Flow Frames:
            </span>
            {relatedFrames.map((f) => {
              const p = report.packetsByFrame[f];
              const isCurrent = f === activeFrame;
              return (
                <button
                  key={f}
                  type="button"
                  onClick={() => setActiveFrame(f)}
                  className={`px-2.5 py-1 text-xs font-mono rounded border whitespace-nowrap shrink-0 transition-colors ${
                    isCurrent
                      ? 'bg-slate-900 text-white border-slate-900 dark:bg-slate-100 dark:text-slate-950 dark:border-slate-100'
                      : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  #{f} {p?.messageLabel ?? ''}
                </button>
              );
            })}
          </div>
        )}

        {/* Inspector View Tabs + Copy Action */}
        <div className="px-6 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
            {([
              ['layers', 'Protocol Dissection'],
              ['hex', 'Hex & ASCII Dump'],
              ['text', 'TEXT Dossier'],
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

          <button
            type="button"
            onClick={() =>
              void handleCopy(
                'dossier',
                activeTab === 'hex' ? hexDump : fullTextDossier
              )
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-md text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            {copiedKey === 'dossier' ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                Copied
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                {activeTab === 'hex' ? 'Copy Hex Dump' : 'Copy TEXT'}
              </>
            )}
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {/* Finding Summary Grid */}
          {request.findingSummary && request.findingSummary.length > 0 && activeFrame === request.frame && (
            <div className="border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50/70 dark:bg-slate-950/60 p-4">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 mb-3">
                Forensic Finding Context
              </div>
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2.5 text-xs">
                {request.findingSummary.map((item) => (
                  <div key={item.label} className="min-w-0">
                    <dt className="text-slate-500 dark:text-slate-400">{item.label}</dt>
                    <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-words">
                      {item.value || '-'}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          )}

          {!packet ? (
            <div className="border border-slate-200 dark:border-slate-800 rounded-lg p-6 text-sm text-slate-600 dark:text-slate-400">
              No individual packet frame was attached to this aggregate heuristic alert. Select any numbered frame using the Prev / Next controls above or click an individual packet row.
            </div>
          ) : activeTab === 'layers' ? (
            /* TAB 1: Wireshark-Style Collapsible Protocol Dissection Tree */
            <div className="space-y-3">
              {packet.layers.map((layer) => {
                const isCollapsed = Boolean(collapsedLayers[layer.name]);
                return (
                  <div
                    key={layer.name}
                    className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden bg-white dark:bg-slate-900"
                  >
                    <button
                      type="button"
                      onClick={() =>
                        setCollapsedLayers((prev) => ({
                          ...prev,
                          [layer.name]: !prev[layer.name],
                        }))
                      }
                      className="w-full px-4 py-3 bg-slate-50 dark:bg-slate-950/60 flex items-center justify-between gap-3 text-left hover:bg-slate-100/80 dark:hover:bg-slate-800/60 transition-colors"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {isCollapsed ? (
                          <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
                        ) : (
                          <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                        )}
                        <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {layer.name}
                        </span>
                      </div>
                      <span className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
                        {layer.summary}
                      </span>
                    </button>

                    {!isCollapsed && (
                      <div className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                        {layer.fields.map((field, idx) => (
                          <div
                            key={`${field.name}-${idx}`}
                            className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-start sm:justify-between gap-1.5 sm:gap-4"
                          >
                            <span className="text-slate-500 dark:text-slate-400 sm:w-52 shrink-0">
                              {field.name}
                            </span>
                            <div className="flex-1 min-w-0 font-mono text-slate-900 dark:text-slate-100 break-words">
                              {field.value}
                              {field.hex && (
                                <span className="ml-2 text-[11px] text-slate-400 dark:text-slate-500">
                                  [0x{field.hex}]
                                </span>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          ) : activeTab === 'hex' ? (
            /* TAB 2: Canonical Wireshark-Style Hex & ASCII Dump */
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
                  {([
                    ['frame', `Full Frame (${Math.floor(packet.rawFrameHex.length / 2)} B)`],
                    ['gsmtap', `GSMTAP (${Math.floor(packet.gsmtapHex.length / 2)} B)`],
                    ['l3', `Layer 3 (${Math.floor(packet.l3Hex.length / 2)} B)`],
                  ] as const).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setHexScope(key)}
                      className={`px-2.5 py-1 text-xs font-mono rounded whitespace-nowrap shrink-0 transition-colors ${
                        hexScope === key
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                  16 bytes/row · Hex + ASCII
                </span>
              </div>

              <pre className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre">
                {hexDump}
              </pre>

              {activeHexString && (
                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    Continuous Wire Hex Stream
                  </div>
                  <div className="p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg font-mono text-xs text-slate-700 dark:text-slate-300 break-all">
                    {activeHexString}
                  </div>
                </div>
              )}
            </div>
          ) : (
            /* TAB 3: Full Plain-TEXT Forensic Packet Dossier */
            <pre className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre">
              {fullTextDossier}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}
