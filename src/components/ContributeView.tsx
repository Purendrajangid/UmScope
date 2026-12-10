import { useState } from 'react';
import {
  Check,
  Code2,
  Copy,
  Database,
  ExternalLink,
  FileCheck2,
  GitBranch,
  Github,
  Linkedin,
  Radio,
  Scale,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';

const MAINTAINER = {
  name: 'Purnendra Jangid',
  githubUrl: 'https://github.com/Purendrajangid',
  githubHandle: '@Purendrajangid',
  linkedinUrl: 'https://www.linkedin.com/in/purnendrajangid/',
  linkedinHandle: 'in/purnendrajangid',
  licenseName: 'Apache License 2.0',
  licenseUrl: 'https://www.apache.org/licenses/LICENSE-2.0',
  year: '2026',
};

const CONTRIBUTION_AREAS = [
  {
    icon: Code2,
    title: '3GPP Protocol Dissectors',
    spec: 'TS 44.018 · TS 24.008 · TS 23.040',
    description:
      'Add or refine Layer 3 dissectors such as SI2ter/SI2quater, Range-512/1024 ARFCN frequency lists, GPRS LLC/SNDCP frames, or AMR-HR/WB speech headers.',
  },
  {
    icon: Database,
    title: 'Offline Reference Databases',
    spec: 'MCC/MNC · IMEI TAC',
    description:
      'Expand the offline MCC/MNC carrier lookup table (regional circles, MVNOs, private networks) and the 8-digit IMEI Type Allocation Code (TAC) vendor directory.',
  },
  {
    icon: ShieldCheck,
    title: 'Detection Rules & Heuristics',
    spec: 'Defensive Security Audit',
    description:
      'Contribute new IMSI-catcher indicators, abnormal RF parameter thresholds, silent SMS signatures, or defensive ciphering compliance checks.',
  },
  {
    icon: Radio,
    title: 'Sanitized Lab PCAP Samples',
    spec: 'GSMTAP · PCAP / PCAPNG',
    description:
      'Share anonymized or synthetic GSMTAP captures from OpenBTS, OsmocomBB, or gr-gsm lab benches to strengthen regression testing across edge cases.',
  },
];

const WORKFLOW_STEPS = [
  {
    step: '01',
    title: 'Open an Issue or Discussion',
    detail:
      'Describe the protocol IE, carrier mapping, or bug you plan to address—and cite the relevant 3GPP specification section when adding dissector logic.',
  },
  {
    step: '02',
    title: 'Fork & Create a Feature Branch',
    detail:
      'Fork the repository on GitHub and isolate your change in a focused branch (e.g. feat/si2quater-dissector or data/mcc-mnc-india).',
  },
  {
    step: '03',
    title: 'Verify Against Lab Captures',
    detail:
      'Confirm zero TypeScript/lint errors and verify your parser against built-in synthetic PCAPs without degrading large-file (.pcapng) performance.',
  },
  {
    step: '04',
    title: 'Submit Your Pull Request',
    detail:
      'Include a short summary, sample decoded output (with any subscriber identities anonymized), and confirm your contribution is licensed under Apache 2.0.',
  },
];

export function ContributeView() {
  const [snippetKind, setSnippetKind] = useState<'plmn' | 'tac'>('plmn');
  const [mcc, setMcc] = useState('404');
  const [mnc, setMnc] = useState('45');
  const [operator, setOperator] = useState('Airtel (Karnataka)');
  const [country, setCountry] = useState('India');

  const [tac, setTac] = useState('35391510');
  const [vendor, setVendor] = useState('Apple iPhone 15 Pro');

  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const generatedSnippet =
    snippetKind === 'plmn'
      ? `// Add to src/engine/mccMncDb.ts -> PLMN_DB\n'${mcc.trim()}-${mnc.trim()}': { operator: '${operator.trim()}', country: '${country.trim()}' },`
      : `// Add to src/engine/decoders.ts -> TAC_DATABASE\n'${tac.replace(/\D/g, '').slice(0, 8)}': '${vendor.trim()}',`;

  const apacheNotice = `Copyright ${MAINTAINER.year} ${MAINTAINER.name}

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.`;

  const copyText = (key: string, value: string) => {
    navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 1800);
  };

  return (
    <div className="space-y-8">
      {/* Header & Maintainer Card */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <div className="text-xs font-mono uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Open-Source Telecom Forensics · {MAINTAINER.licenseName}
            </div>
            <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
              Contribute to UmScope
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              UmScope literally means <span className="font-medium text-slate-800 dark:text-slate-200">“a forensic scope for the GSM Um air interface.”</span>{' '}
              Contributions from RF engineers, cellular security researchers, and web developers help keep GSM protocol dissection open, transparent, and strictly local-first.
            </p>
          </div>

          <div className="border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 rounded-md p-4 min-w-[270px] space-y-3 shrink-0">
            <div className="flex items-center gap-2.5">
              <UserCheck className="w-4 h-4 text-slate-700 dark:text-slate-300 shrink-0" />
              <div>
                <div className="text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Creator & Maintainer
                </div>
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {MAINTAINER.name}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-2 pt-1 border-t border-slate-200 dark:border-slate-800">
              <a
                href={MAINTAINER.githubUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded hover:border-slate-400 dark:hover:border-slate-500 transition-colors whitespace-nowrap shrink-0"
              >
                <Github className="w-3.5 h-3.5" />
                {MAINTAINER.githubHandle}
                <ExternalLink className="w-3 h-3 text-slate-400" />
              </a>
              <a
                href={MAINTAINER.linkedinUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded hover:border-slate-400 dark:hover:border-slate-500 transition-colors whitespace-nowrap shrink-0"
              >
                <Linkedin className="w-3.5 h-3.5" />
                LinkedIn
                <ExternalLink className="w-3 h-3 text-slate-400" />
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* Defensive Scope & Privacy Policy */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
            Defensive & Authorized Research Scope
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            UmScope is built exclusively for authorized network auditing, cellular security research, education, and defensive incident response. Pull requests introducing offensive cipher-cracking, keystream recovery, or active RF jamming/transmission tools are out of scope and will not be merged.
          </p>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            <FileCheck2 className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
            PCAP Privacy & Anonymization Policy
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Never commit or attach live captures containing unredacted subscriber IMSIs, IMEIs, personal phone numbers, or private SMS contents. Please submit synthetic captures or anonymized traces generated on isolated test networks (e.g., <span className="font-mono text-slate-800 dark:text-slate-200">MCC 001 / MNC 01</span>).
          </p>
        </div>
      </section>

      {/* Ways to Contribute */}
      <section className="space-y-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            High-Impact Ways to Contribute
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Core areas where community expertise directly improves UmScope accuracy and coverage.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {CONTRIBUTION_AREAS.map((area) => {
            const Icon = area.icon;
            return (
              <div
                key={area.title}
                className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                    <Icon className="w-4 h-4 text-slate-600 dark:text-slate-400 shrink-0" />
                    {area.title}
                  </div>
                  <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {area.spec}
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {area.description}
                </p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Interactive PR Entry Formatter (MCC/MNC & IMEI TAC) */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Quick Database Contribution Formatter
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Generate a ready-to-paste TypeScript entry for a missing MCC/MNC carrier or 8-digit IMEI TAC vendor pull request.
            </p>
          </div>
          <div className="flex items-center gap-1 bg-slate-100 dark:bg-slate-950 p-1 rounded border border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setSnippetKind('plmn')}
              className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                snippetKind === 'plmn'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-700'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              MCC/MNC Carrier
            </button>
            <button
              type="button"
              onClick={() => setSnippetKind('tac')}
              className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                snippetKind === 'tac'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-700'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              IMEI TAC Vendor
            </button>
          </div>
        </div>

        <div className="p-5 space-y-4">
          {snippetKind === 'plmn' ? (
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
              <label className="space-y-1 text-xs">
                <span className="text-slate-500 dark:text-slate-400 font-medium">MCC (3 digits)</span>
                <input
                  type="text"
                  value={mcc}
                  onChange={(e) => setMcc(e.target.value)}
                  className="w-full px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="space-y-1 text-xs">
                <span className="text-slate-500 dark:text-slate-400 font-medium">MNC (2–3 digits)</span>
                <input
                  type="text"
                  value={mnc}
                  onChange={(e) => setMnc(e.target.value)}
                  className="w-full px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="space-y-1 text-xs">
                <span className="text-slate-500 dark:text-slate-400 font-medium">Operator Name</span>
                <input
                  type="text"
                  value={operator}
                  onChange={(e) => setOperator(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="space-y-1 text-xs">
                <span className="text-slate-500 dark:text-slate-400 font-medium">Country</span>
                <input
                  type="text"
                  value={country}
                  onChange={(e) => setCountry(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="space-y-1 text-xs">
                <span className="text-slate-500 dark:text-slate-400 font-medium">8-Digit IMEI TAC</span>
                <input
                  type="text"
                  value={tac}
                  onChange={(e) => setTac(e.target.value)}
                  className="w-full px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="space-y-1 text-xs sm:col-span-2">
                <span className="text-slate-500 dark:text-slate-400 font-medium">Manufacturer & Device Model</span>
                <input
                  type="text"
                  value={vendor}
                  onChange={(e) => setVendor(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100"
                />
              </label>
            </div>
          )}

          <div className="relative bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-3.5">
            <pre className="text-xs font-mono text-slate-800 dark:text-slate-200 overflow-x-auto pr-20">
              {generatedSnippet}
            </pre>
            <button
              type="button"
              onClick={() => copyText('snippet', generatedSnippet)}
              className="absolute top-2.5 right-2.5 inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              {copiedKey === 'snippet' ? (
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
          </div>
        </div>
      </section>

      {/* Contribution Workflow */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <GitBranch className="w-4 h-4 text-slate-600 dark:text-slate-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Pull Request Workflow
            </h3>
          </div>
          <a
            href={MAINTAINER.githubUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="text-xs font-mono text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1 whitespace-nowrap shrink-0"
          >
            Open GitHub
            <ExternalLink className="w-3 h-3" />
          </a>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-slate-800">
          {WORKFLOW_STEPS.map((s) => (
            <div key={s.step} className="p-5 space-y-1.5">
              <div className="font-mono text-xs font-semibold text-slate-400 dark:text-slate-500">
                STEP {s.step}
              </div>
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {s.title}
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {s.detail}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Apache License 2.0 Section */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Scale className="w-4 h-4 text-slate-600 dark:text-slate-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                License — {MAINTAINER.licenseName}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Copyright © {MAINTAINER.year} {MAINTAINER.name}. All contributions submitted to UmScope are licensed under Apache-2.0.
              </p>
            </div>
          </div>
          <a
            href={MAINTAINER.licenseUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="text-xs font-mono text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1 whitespace-nowrap shrink-0"
          >
            Full Apache-2.0 Text
            <ExternalLink className="w-3 h-3" />
          </a>
        </div>

        <div className="p-5 space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded space-y-1.5">
              <div className="font-semibold text-emerald-700 dark:text-emerald-400 uppercase tracking-wider text-[11px]">
                Permissions
              </div>
              <ul className="space-y-1 text-slate-600 dark:text-slate-400">
                <li>Commercial & private use</li>
                <li>Modification & distribution</li>
                <li>Explicit patent grant</li>
              </ul>
            </div>

            <div className="p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded space-y-1.5">
              <div className="font-semibold text-blue-700 dark:text-blue-400 uppercase tracking-wider text-[11px]">
                Conditions
              </div>
              <ul className="space-y-1 text-slate-600 dark:text-slate-400">
                <li>Preserve copyright & license notice</li>
                <li>Document significant file modifications</li>
                <li>Include NOTICE file if distributed</li>
              </ul>
            </div>

            <div className="p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded space-y-1.5">
              <div className="font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider text-[11px]">
                Limitations
              </div>
              <ul className="space-y-1 text-slate-600 dark:text-slate-400">
                <li>No trademark rights granted</li>
                <li>Provided “as is” without warranty</li>
                <li>No author liability</li>
              </ul>
            </div>
          </div>

          <div className="relative bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-4">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-2">
              Standard Apache-2.0 Boilerplate Notice
            </div>
            <pre className="text-xs font-mono text-slate-700 dark:text-slate-300 whitespace-pre-wrap leading-relaxed">
              {apacheNotice}
            </pre>
            <button
              type="button"
              onClick={() => copyText('license', apacheNotice)}
              className="absolute top-3 right-3 inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              {copiedKey === 'license' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Copy Notice
                </>
              )}
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
