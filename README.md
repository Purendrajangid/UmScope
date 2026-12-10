# UmScope

> **A forensic scope for the GSM Um air interface.**

[![Live App](https://img.shields.io/badge/Live_Demo-GitHub_Pages-0F172A.svg)](https://purendrajangid.github.io/UmScope/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![TypeScript](https://img.shields.io/badge/TypeScript-React_19-3178C6.svg)](https://www.typescriptlang.org/)
[![Client-Side](https://img.shields.io/badge/Processing-100%25_Local_Browser-0F766E.svg)](#privacy-ethics--defensive-scope)

**UmScope** is a 100% client-side GSM cellular forensics and protocol analysis workbench for inspecting binary **GSMTAP `.pcap` / `.pcapng`** captures and **`tshark -T fields` `.tsv`** exports directly in your browser—with zero packet data ever leaving your machine.

---

## Live Public URL

**[https://purendrajangid.github.io/UmScope/](https://purendrajangid.github.io/UmScope/)**

---

## Key Capabilities

- **Binary PCAP / PCAPNG & LAPDm Reassembly**: Pure browser-side dissection of GSMTAP Um captures with 3GPP TS 44.006 LAPDm `M=1..M=0` multi-frame I-frame reassembly.
- **Investigate Workbench**:
  - **MS ↔ BTS Sequence Ladder**: Chronological air-interface call flow per IMSI, TMSI, or phone number.
  - **Communication Graph**: Interactive entity topology linking Cell Towers, Subscribers, Calls, and SMS parties.
  - **Multi-PCAP Diff**: Side-by-side comparison of Baseline vs. Target captures (towers, ciphering policies, recurring IMSIs/IMEIs, and alert deltas).
- **Wireshark-Style Packet Explorer & Hex Inspector**: Search and filter dissected frames by protocol layer (`RR`, `MM`, `CC`, `SMS`, `BCCH`), direction (`UL`/`DL`), message text, or raw hex byte sequence (e.g. `06 35`, `2b 2b`).
- **Voice Traffic Analysis & Waveform Modal**: Detects TCH/F, TCH/H, GSM-FR (TS 06.10), GSM-EFR, and AMR speech frames, tracks RR Assignment Command handoffs (`0x2E`), visualizes speech frame energy/payload structure, and exports cleartext `.gsm` streams.
- **Calls, SMS, Paging & USSD**:
  - Full CC call lifecycles (Setup → Alerting → Connect → Disconnect + cause codes & BCD TON/NPI).
  - GSM 7-bit, UCS-2, alphanumeric senders, multipart UDH, Class 0 Flash SMS, and **Type 0 Silent SMS (`TP-PID 0x40`)** detection.
  - RR Paging Request Type 1/2/3 (`0x21`/`0x22`/`0x24`), RR Immediate Assignment (`0x3F`) with Timing Advance distance estimation, and USSD (`PD 0x0B`).
- **Cell Towers, SI 1–6, RF Telemetry & GPRS**:
  - Offline **MCC/MNC operator & country resolution** and **ARFCN-to-MHz** frequency mapping (3GPP TS 45.005).
  - System Information 1–6 parameters (**T3212**, **Cell Reselect Offset CRO**, Cell Allocation & Neighbor ARFCN lists).
  - SACCH **RR Measurement Reports (`0x15`)** with serving cell **RxLev (dBm)** trend chart and **RxQual (BER)**.
  - **GPRS GMM / SM** (`PD 0x08` / `0x0A`) Attach, Routing Area Update, and PDP Context events.
- **Defensive Ciphering & Authentication Audit**:
  - Flags cleartext `A5/0`, broken `A5/2`, legacy `A5/1`, and replayed `RAND`/`SRES` authentication challenges.
  - **L2 Fill-Frame Randomization Audit (3GPP TS 44.006 §5.2)** detecting static `0x2B` padding exposure under weak ciphers.
- **Forensic Exports**: Export findings as standalone **HTML reports**, **TXT dossiers**, **JSON**, **CSV**, or copyable **Wireshark display filters**.

---

## Local Development

```bash
# Clone the repository
git clone https://github.com/Purendrajangid/UmScope.git
cd UmScope

# Install dependencies
npm install --legacy-peer-deps

# Start local dev server (http://localhost:3000)
npm run dev

# Type-check & production build
npm run lint
npm run build
```

---

## Privacy, Ethics & Defensive Scope

- **100% Local Processing**: All capture parsing runs entirely inside the browser. No `.pcap`, `.pcapng`, or subscriber metadata is uploaded to any server.
- **Authorized & Defensive Use Only**: UmScope is designed strictly for authorized telecom auditing, academic research, and defensive RF forensics. Offensive decryption or keystream cracking tools are intentionally out of scope.
- **PCAP Anonymization**: `.pcap`, `.pcapng`, and `.cap` files are excluded via `.gitignore`. Never commit live captures containing real subscriber IMSIs, IMEIs, phone numbers, or SMS messages.

---

## Author & Maintainer

- **Purnendra Jangid**
- GitHub: [https://github.com/Purendrajangid](https://github.com/Purendrajangid)
- LinkedIn: [https://www.linkedin.com/in/purnendrajangid/](https://www.linkedin.com/in/purnendrajangid/)

---

## License

Copyright © 2026 **Purnendra Jangid**.  
Licensed under the **Apache License, Version 2.0**. You may obtain a copy of the License at [http://www.apache.org/licenses/LICENSE-2.0](http://www.apache.org/licenses/LICENSE-2.0).
