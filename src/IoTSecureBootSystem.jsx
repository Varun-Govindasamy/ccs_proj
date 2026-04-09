import { useState, useEffect, useRef, useCallback } from "react";

// ─── Crypto helpers (pure JS simulation) ──────────────────────────────────────
function fakeHex(seed, len = 32) {
  let h = "";
  let s = seed * 2654435761;
  for (let i = 0; i < len; i++) {
    s = ((s ^ (s >> 15)) * 2246822519) >>> 0;
    s = ((s ^ (s >> 13)) * 3266489917) >>> 0;
    s ^= s >> 16;
    h += (s & 0xff).toString(16).padStart(2, "0");
    if (i % 4 === 3 && i < len - 1) h += " ";
  }
  return h.toUpperCase();
}

function fakeSign(data, key) {
  return fakeHex(data.length * 31 + key * 17, 32);
}

function fakeHash(data) {
  return fakeHex(data.split("").reduce((a, c) => a * 31 + c.charCodeAt(0), 7) >>> 0, 32);
}

function fakeVerify(sig, pubKey) {
  return true; // success path
}

function fakeVerifyFail(sig, pubKey) {
  return false;
}

// ─── Scenarios ─────────────────────────────────────────────────────────────────
const SCENARIOS = {
  success: { label: "Normal Boot", color: "#22c55e", desc: "All signatures valid, device boots securely" },
  tampered: { label: "Tampered Firmware", color: "#ef4444", desc: "Firmware hash mismatch detected — boot halted" },
  rollback: { label: "Rollback Attack", color: "#f97316", desc: "Attacker tries to flash old vulnerable firmware" },
  mitm: { label: "MITM OTA Attack", color: "#a855f7", desc: "Man-in-the-middle intercepts OTA update" },
};

// ─── Boot stage definitions ─────────────────────────────────────────────────────
function buildStages(scenario, fw) {
  const privKey = fakeHex(42, 16);
  const pubKey  = fakeHex(99, 16);
  const fwHash  = fakeHash(fw.name + fw.version);
  const sig     = fakeSign(fw.name.length, 42);
  const tampered = fakeHex(13, 32);
  const mitmSig  = fakeHex(77, 32);

  const ok  = { icon: "✓", color: "#22c55e" };
  const err = { icon: "✗", color: "#ef4444" };
  const warn= { icon: "!", color: "#f97316" };

  // Which stages fail per scenario
  const fail = {
    success:  [false, false, false, false, false, false, false],
    tampered: [false, false, true,  true,  true,  true,  true ],
    rollback: [false, false, false, false, true,  true,  true ],
    mitm:     [false, false, false, false, false, true,  true ],
  }[scenario];

  return [
    {
      id: 0, phase: "ROM BOOTLOADER", badge: "Stage 0",
      title: "Hardware Root of Trust Init",
      detail: "CPU resets. ROM code (immutable, burned at factory) initialises hardware registers and reads the Root Public Key Hash from one-time-programmable eFuse memory. This key hash cannot be modified post-manufacture.",
      inputs: [
        { label: "eFuse OTP", value: pubKey.slice(0, 24) + "…", tag: "HARDWARE" },
      ],
      outputs: [
        { label: "Root PubKey loaded", value: pubKey.slice(0, 24) + "…", tag: "TRUSTED" },
      ],
      result: ok, fail: false,
      code: `// ROM (immutable, factory-burned)
uint8_t root_pubkey[32];
efuse_read(ROOT_PUBKEY_FUSE, root_pubkey, 32);
// eFuse: write-once, physically unforgeable`
    },
    {
      id: 1, phase: "ROM BOOTLOADER", badge: "Stage 0",
      title: "Stage-1 Bootloader Hash Verify",
      detail: "ROM computes SHA-256 over the Stage-1 bootloader image in flash, then compares against the expected hash embedded in ROM. If mismatched, CPU halts — no code runs.",
      inputs: [
        { label: "Stage-1 image", value: fakeHex(55, 8) + "…", tag: "FLASH" },
        { label: "Expected hash", value: fakeHex(99, 8) + "…", tag: "ROM" },
      ],
      outputs: [
        { label: "SHA-256 result", value: fakeHex(99, 8) + "…", tag: "MATCH" },
      ],
      result: ok, fail: false,
      code: `uint8_t computed[32], expected[32];
sha256(stage1_flash_region, computed);
rom_read_expected_hash(expected);
if (memcmp(computed, expected, 32) != 0)
  cpu_halt(); // BOOT ABORT`
    },
    {
      id: 2, phase: "STAGE-1 BOOTLOADER", badge: "Stage 1",
      title: "ECDSA Firmware Signature Verify",
      detail: scenario === "tampered"
        ? "Stage-1 reads the ECDSA-P256 signature attached to the firmware image. It verifies against the manufacturer's public key. ⚠ The firmware was modified after signing — the signature is INVALID."
        : "Stage-1 reads the ECDSA-P256 signature attached to the firmware image and verifies it against the manufacturer's public key stored securely. Signature matches — firmware is authentic.",
      inputs: [
        { label: "Firmware sig", value: scenario === "tampered" ? mitmSig.slice(0,24)+"…" : sig.slice(0,24)+"…", tag: scenario === "tampered" ? "INVALID" : "SIGNED" },
        { label: "Manufacturer PubKey", value: pubKey.slice(0, 24) + "…", tag: "TRUSTED" },
      ],
      outputs: [
        { label: "ECDSA result", value: scenario === "tampered" ? "VERIFICATION FAILED" : "VERIFICATION PASSED", tag: scenario === "tampered" ? "FAIL" : "PASS" },
      ],
      result: fail[2] ? err : ok, fail: fail[2],
      code: scenario === "tampered"
        ? `// ECDSA-P256 verify
int r = ecdsa_verify(fw_sig, fw_hash, mfr_pubkey);
// r = -1 (FAIL) — signature mismatch!
if (r != 0) {
  log_security_event(TAMPER_DETECTED);
  halt_and_erase_keys(); // BOOT ABORT
}`
        : `// ECDSA-P256 verify
int r = ecdsa_verify(fw_sig, fw_hash, mfr_pubkey);
// r = 0 (SUCCESS)
if (r != 0) halt_and_erase_keys();`
    },
    {
      id: 3, phase: "STAGE-1 BOOTLOADER", badge: "Stage 1",
      title: "SHA-256 Integrity Check",
      detail: scenario === "tampered"
        ? "⚠ Boot already aborted at Stage 2. Even if this stage ran: the computed hash of the tampered firmware would NOT match the hash in the signed manifest."
        : "Stage-1 computes SHA-256 over the entire firmware binary and compares against the hash field in the verified manifest. This catches any bit-flip corruption in flash storage.",
      inputs: [
        { label: "Firmware binary", value: fakeHex(fw.name.length, 8) + "…", tag: "FLASH" },
        { label: "Manifest hash", value: fwHash.slice(0, 24) + "…", tag: "VERIFIED" },
      ],
      outputs: [
        { label: "Integrity result", value: scenario === "tampered" ? "ABORTED (prev stage)" : "SHA-256 MATCH", tag: scenario === "tampered" ? "SKIP" : "PASS" },
      ],
      result: fail[3] ? warn : ok, fail: fail[3],
      code: `uint8_t computed[32];
sha256(firmware_region, fw_size, computed);
if (memcmp(computed, manifest.hash, 32) != 0)
  halt(); // Corruption / tampering detected`
    },
    {
      id: 4, phase: "STAGE-2 OS", badge: "Stage 2",
      title: "Rollback Version Check",
      detail: scenario === "rollback"
        ? `⚠ Rollback attack detected! Attacker is trying to flash firmware v${fw.attackVersion} (old, vulnerable). The device's monotonic counter is at ${fw.counter}, which is higher than the firmware's version counter. BOOT BLOCKED.`
        : `Firmware version counter (${fw.counter}) is read from hardware monotonic counter (tamper-proof, can only increment). Firmware declares counter ≥ ${fw.counter}. Downgrade is impossible.`,
      inputs: [
        { label: "HW monotonic counter", value: String(fw.counter), tag: "HARDWARE" },
        { label: "Firmware version field", value: scenario === "rollback" ? fw.attackVersion : fw.version, tag: scenario === "rollback" ? "OUTDATED" : "CURRENT" },
      ],
      outputs: [
        { label: "Rollback check", value: scenario === "rollback" ? "ROLLBACK DETECTED — ABORT" : "VERSION OK", tag: scenario === "rollback" ? "FAIL" : "PASS" },
      ],
      result: fail[4] ? err : ok, fail: fail[4],
      code: scenario === "rollback"
        ? `uint32_t hw_ctr = monotonic_counter_read(); // = ${fw.counter}
uint32_t fw_ctr  = firmware_version_counter(); // = ${parseInt(fw.attackVersion) || 2}
if (fw_ctr < hw_ctr) {
  log_security_event(ROLLBACK_ATTEMPT);
  halt(); // Rollback blocked
}`
        : `uint32_t hw_ctr = monotonic_counter_read(); // = ${fw.counter}
uint32_t fw_ctr  = firmware_version_counter();
if (fw_ctr < hw_ctr) halt(); // Rollback blocked
monotonic_counter_increment(); // Ratchet forward`
    },
    {
      id: 5, phase: "ATTESTATION", badge: "Remote",
      title: "PCR Measurement & Attestation Report",
      detail: scenario === "mitm"
        ? "⚠ MITM Attack: Attacker intercepts the OTA channel and sends a spoofed firmware package. The attestation report would contain mismatched PCR values — server detects the compromise."
        : "The device measures all boot components (using Platform Configuration Registers), signs the measurement report with its unique device identity key (stored in TPM/TrustZone), and sends it to the attestation server.",
      inputs: [
        { label: "PCR[0] ROM hash", value: fakeHex(1, 6) + "…", tag: "TPM" },
        { label: "PCR[1] Stage-1 hash", value: fakeHex(2, 6) + "…", tag: "TPM" },
        { label: "PCR[2] FW hash", value: scenario === "mitm" ? fakeHex(77, 6) + "… ⚠" : fakeHex(3, 6) + "…", tag: scenario === "mitm" ? "SPOOFED" : "TPM" },
        { label: "Device ID key", value: fakeHex(55, 6) + "…", tag: "TRUSTZONE" },
      ],
      outputs: [
        { label: "Attestation report", value: scenario === "mitm" ? "PCR MISMATCH FLAGGED" : "SIGNED REPORT READY", tag: scenario === "mitm" ? "FAIL" : "READY" },
      ],
      result: fail[5] ? err : ok, fail: fail[5],
      code: scenario === "mitm"
        ? `// Server validates PCR values
tpm_extend_pcr(0, sha256(rom_image));
tpm_extend_pcr(1, sha256(stage1_image));
tpm_extend_pcr(2, sha256(fw_image)); // tampered!
report = tpm_sign_quote(device_id_key);
// Server: expected_pcr[2] != actual_pcr[2]
// → ACCESS DENIED, alert raised`
        : `tpm_extend_pcr(0, sha256(rom_image));
tpm_extend_pcr(1, sha256(stage1_image));
tpm_extend_pcr(2, sha256(fw_image));
nonce = server_challenge(); // replay protection
report = tpm_sign_quote(device_id_key, nonce);
send_to_attestation_server(report);`
    },
    {
      id: 6, phase: "RUNTIME", badge: "Runtime",
      title: "Server Validates & Grants Access",
      detail: scenario !== "success"
        ? "Boot process was aborted or flagged in a previous stage. The device does not receive an access token. Security team is alerted. Device remains isolated from the network."
        : "Attestation server verifies the TPM quote signature, checks PCR values against golden reference values, and issues a short-lived access token. Device is admitted to the network. Secure boot complete.",
      inputs: [
        { label: "Signed attestation quote", value: fakeHex(88, 8) + "…", tag: "DEVICE" },
        { label: "Golden PCR reference", value: fakeHex(33, 8) + "…", tag: "SERVER" },
      ],
      outputs: [
        { label: "Attestation result", value: scenario === "success" ? "TRUSTED — access token issued" : "REJECTED — device isolated", tag: scenario === "success" ? "TRUSTED" : "BLOCKED" },
      ],
      result: fail[6] ? err : ok, fail: fail[6],
      code: scenario === "success"
        ? `// Attestation server (Python/FastAPI)
def verify_attestation(report, nonce):
    sig_ok = ecdsa_verify(report.sig, device_pubkey)
    pcr_ok = report.pcr_values == golden_reference
    nonce_ok = report.nonce == expected_nonce
    if sig_ok and pcr_ok and nonce_ok:
        return issue_jwt_token(device_id, ttl=3600)
    raise SecurityException("Attestation failed")`
        : `// Device blocked
def verify_attestation(report, nonce):
    # PCR mismatch / signature invalid / prev stage aborted
    alert_security_team(device_id, reason)
    quarantine_device(device_id)
    raise SecurityException("Boot integrity compromised")`
    },
  ];
}

// ─── Firmware presets ──────────────────────────────────────────────────────────
const FIRMWARES = [
  { id: "fw1", name: "ThermoSense-IoT", version: "v3.2.1", counter: 12, attackVersion: "v1.4.0", size: "248 KB" },
  { id: "fw2", name: "GatewayEdge-OS",  version: "v2.0.8", counter: 8,  attackVersion: "v1.1.0", size: "512 KB" },
  { id: "fw3", name: "SensorNode-RTOS", version: "v4.1.0", counter: 20, attackVersion: "v2.8.0", size: "124 KB" },
];

// ─── Tag colors ────────────────────────────────────────────────────────────────
const TAG_COLORS = {
  HARDWARE: { bg: "#1e3a5f", text: "#60a5fa" },
  FLASH:    { bg: "#1e2d3a", text: "#7dd3fc" },
  ROM:      { bg: "#1a2a1a", text: "#86efac" },
  TRUSTED:  { bg: "#14291a", text: "#4ade80" },
  SIGNED:   { bg: "#14291a", text: "#4ade80" },
  VERIFIED: { bg: "#14291a", text: "#4ade80" },
  CURRENT:  { bg: "#14291a", text: "#4ade80" },
  MATCH:    { bg: "#14291a", text: "#4ade80" },
  PASS:     { bg: "#14291a", text: "#4ade80" },
  READY:    { bg: "#14291a", text: "#4ade80" },
  TRUSTED2: { bg: "#14291a", text: "#4ade80" },
  TPM:      { bg: "#2d1f4a", text: "#c084fc" },
  TRUSTZONE:{ bg: "#2d1f4a", text: "#c084fc" },
  DEVICE:   { bg: "#2d1f4a", text: "#c084fc" },
  SERVER:   { bg: "#1e3a5f", text: "#60a5fa" },
  FAIL:     { bg: "#3a1a1a", text: "#f87171" },
  INVALID:  { bg: "#3a1a1a", text: "#f87171" },
  OUTDATED: { bg: "#3a1a1a", text: "#f87171" },
  SPOOFED:  { bg: "#3a1a1a", text: "#f87171" },
  BLOCKED:  { bg: "#3a1a1a", text: "#f87171" },
  ABORT:    { bg: "#3a1a1a", text: "#f87171" },
  SKIP:     { bg: "#2d2010", text: "#fb923c" },
};

function Tag({ label }) {
  const c = TAG_COLORS[label] || TAG_COLORS.HARDWARE;
  return (
    <span style={{
      background: c.bg, color: c.text,
      fontSize: 9, letterSpacing: 1.2, padding: "2px 6px",
      borderRadius: 3, fontWeight: 700, fontFamily: "monospace",
    }}>{label}</span>
  );
}

// ─── Stage card ────────────────────────────────────────────────────────────────
function StageCard({ stage, active, done, current }) {
  const [expanded, setExpanded] = useState(false);

  useEffect(() => {
    if (current) setExpanded(true);
  }, [current]);

  const borderColor = stage.fail
    ? "#ef4444"
    : done
    ? "#22c55e"
    : active
    ? "#3b82f6"
    : "#1f2937";

  const bgColor = stage.fail
    ? "rgba(239,68,68,0.06)"
    : active
    ? "rgba(59,130,246,0.06)"
    : done
    ? "rgba(34,197,94,0.04)"
    : "rgba(255,255,255,0.02)";

  return (
    <div style={{
      border: `1px solid ${borderColor}`,
      borderRadius: 10,
      background: bgColor,
      marginBottom: 10,
      overflow: "hidden",
      transition: "border-color 0.4s, background 0.4s",
    }}>
      {/* Header */}
      <div
        onClick={() => setExpanded(e => !e)}
        style={{
          display: "flex", alignItems: "center", gap: 12,
          padding: "12px 16px", cursor: "pointer",
        }}
      >
        {/* Status circle */}
        <div style={{
          width: 28, height: 28, borderRadius: "50%", flexShrink: 0,
          display: "flex", alignItems: "center", justifyContent: "center",
          fontSize: 13, fontWeight: 700,
          background: stage.fail
            ? "rgba(239,68,68,0.2)"
            : done
            ? "rgba(34,197,94,0.2)"
            : active
            ? "rgba(59,130,246,0.2)"
            : "rgba(255,255,255,0.05)",
          color: stage.fail ? "#ef4444" : done ? "#22c55e" : active ? "#60a5fa" : "#374151",
          border: `1.5px solid ${stage.fail ? "#ef4444" : done ? "#22c55e" : active ? "#3b82f6" : "#1f2937"}`,
          transition: "all 0.3s",
        }}>
          {done || active ? (stage.fail ? "✗" : done ? "✓" : "…") : stage.id + 1}
        </div>

        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span style={{
              fontSize: 9, letterSpacing: 1.5, padding: "2px 7px", borderRadius: 3,
              background: "rgba(255,255,255,0.07)", color: "#6b7280", fontFamily: "monospace",
            }}>{stage.badge}</span>
            <span style={{
              fontSize: 9, letterSpacing: 1.5, color: "#4b5563",
              fontFamily: "monospace",
            }}>{stage.phase}</span>
          </div>
          <div style={{
            fontSize: 13, fontWeight: 600, color: active ? "#e2e8f0" : done ? "#d1d5db" : "#6b7280",
            marginTop: 2, fontFamily: "monospace",
          }}>{stage.title}</div>
        </div>

        <div style={{
          fontSize: 11, color: "#4b5563", flexShrink: 0,
          transform: expanded ? "rotate(180deg)" : "none", transition: "transform 0.2s",
        }}>▾</div>
      </div>

      {/* Expanded body */}
      {expanded && (
        <div style={{ borderTop: "1px solid rgba(255,255,255,0.06)", padding: "14px 16px" }}>
          {/* Description */}
          <p style={{ fontSize: 12, color: "#9ca3af", lineHeight: 1.7, marginBottom: 14 }}>
            {stage.detail}
          </p>

          {/* IO rows */}
          <div style={{ display: "flex", gap: 10, marginBottom: 14, flexWrap: "wrap" }}>
            {/* Inputs */}
            <div style={{ flex: 1, minWidth: 180 }}>
              <div style={{ fontSize: 9, letterSpacing: 1.5, color: "#4b5563", marginBottom: 6, fontFamily: "monospace" }}>INPUTS</div>
              {stage.inputs.map((inp, i) => (
                <div key={i} style={{ background: "rgba(0,0,0,0.3)", borderRadius: 6, padding: "7px 10px", marginBottom: 5 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 3 }}>
                    <span style={{ fontSize: 11, color: "#6b7280" }}>{inp.label}</span>
                    <Tag label={inp.tag} />
                  </div>
                  <div style={{ fontSize: 10, color: "#60a5fa", fontFamily: "monospace", wordBreak: "break-all" }}>{inp.value}</div>
                </div>
              ))}
            </div>

            {/* Arrow */}
            <div style={{ display: "flex", alignItems: "center", fontSize: 18, color: "#374151" }}>→</div>

            {/* Outputs */}
            <div style={{ flex: 1, minWidth: 180 }}>
              <div style={{ fontSize: 9, letterSpacing: 1.5, color: "#4b5563", marginBottom: 6, fontFamily: "monospace" }}>OUTPUT</div>
              {stage.outputs.map((out, i) => (
                <div key={i} style={{
                  background: stage.fail ? "rgba(239,68,68,0.08)" : "rgba(34,197,94,0.06)",
                  borderRadius: 6, padding: "7px 10px", marginBottom: 5,
                  border: `1px solid ${stage.fail ? "rgba(239,68,68,0.2)" : "rgba(34,197,94,0.15)"}`,
                }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 3 }}>
                    <span style={{ fontSize: 11, color: "#6b7280" }}>{out.label}</span>
                    <Tag label={out.tag} />
                  </div>
                  <div style={{ fontSize: 10, color: stage.fail ? "#f87171" : "#4ade80", fontFamily: "monospace", wordBreak: "break-all" }}>
                    {out.value}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Code block */}
          <div>
            <div style={{ fontSize: 9, letterSpacing: 1.5, color: "#4b5563", marginBottom: 6, fontFamily: "monospace" }}>IMPLEMENTATION</div>
            <pre style={{
              background: "rgba(0,0,0,0.5)", borderRadius: 6, padding: "10px 12px",
              fontSize: 10.5, color: "#86efac", fontFamily: "'Courier New', monospace",
              overflowX: "auto", lineHeight: 1.7, margin: 0,
              border: "1px solid rgba(255,255,255,0.06)",
            }}>{stage.code}</pre>
          </div>

          {/* Fail banner */}
          {stage.fail && (
            <div style={{
              marginTop: 12, padding: "10px 14px", borderRadius: 7,
              background: "rgba(239,68,68,0.12)", border: "1px solid rgba(239,68,68,0.35)",
              display: "flex", alignItems: "center", gap: 10,
            }}>
              <div style={{ fontSize: 20 }}>🛑</div>
              <div>
                <div style={{ fontSize: 12, fontWeight: 700, color: "#ef4444", fontFamily: "monospace" }}>BOOT ABORTED</div>
                <div style={{ fontSize: 11, color: "#9ca3af" }}>Security violation detected. CPU halts. Keys erased. Alert raised.</div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── Architecture diagram (SVG) ────────────────────────────────────────────────
function ArchDiagram({ currentStage, scenario }) {
  const phaseColors = ["#1e3a5f", "#1a2a1a", "#2d1f4a", "#1f1f2e", "#1f2d1f", "#2d1a2d", "#1a1a2d"];
  const activePhaseColors = ["#2563eb", "#16a34a", "#7c3aed", "#0891b2", "#15803d", "#9333ea", "#1d4ed8"];

  const nodes = [
    { x: 30, y: 70, w: 100, h: 38, label: "ROM (eFuse)", sub: "Stage 0", stage: 0 },
    { x: 150, y: 70, w: 100, h: 38, label: "SHA-256", sub: "Hash verify", stage: 1 },
    { x: 270, y: 70, w: 110, h: 38, label: "ECDSA-P256", sub: "Sig verify", stage: 2 },
    { x: 400, y: 70, w: 100, h: 38, label: "Integrity", sub: "FW hash", stage: 3 },
    { x: 520, y: 70, w: 100, h: 38, label: "Rollback", sub: "Counter check", stage: 4 },
    { x: 30, y: 160, w: 110, h: 38, label: "PCR + TPM", sub: "Attestation", stage: 5 },
    { x: 160, y: 160, w: 110, h: 38, label: "Server Verify", sub: "Grant / Block", stage: 6 },
  ];

  const arrows = [
    { x1: 130, y1: 89, x2: 150, y2: 89 },
    { x1: 250, y1: 89, x2: 270, y2: 89 },
    { x1: 380, y1: 89, x2: 400, y2: 89 },
    { x1: 500, y1: 89, x2: 520, y2: 89 },
    { x1: 570, y1: 108, x2: 570, y2: 140, x3: 30, y3: 140, x4: 30, y4: 160 },
    { x1: 140, y1: 179, x2: 160, y2: 179 },
  ];

  return (
    <svg width="100%" viewBox="0 0 640 215" style={{ overflow: "visible" }}>
      <defs>
        <marker id="a2" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
          <path d="M2 1L8 5L2 9" fill="none" stroke="#374151" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        </marker>
        <marker id="a2ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
          <path d="M2 1L8 5L2 9" fill="none" stroke="#22c55e" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        </marker>
      </defs>

      {/* Arrows */}
      {arrows.map((a, i) => {
        const done = i < currentStage;
        if (a.x3 !== undefined) {
          // L-shaped path
          return (
            <path key={i} d={`M${a.x1} ${a.y1} L${a.x1} ${a.y2} L${a.x3} ${a.y3} L${a.x3} ${a.y4}`}
              fill="none" stroke={done ? "#22c55e" : "#1f2937"} strokeWidth={done ? 1.5 : 1}
              markerEnd={`url(#${done ? "a2ok" : "a2"})`}
              style={{ transition: "stroke 0.4s" }} />
          );
        }
        return (
          <line key={i} x1={a.x1} y1={a.y1} x2={a.x2} y2={a.y2}
            stroke={done ? "#22c55e" : "#1f2937"} strokeWidth={done ? 1.5 : 1}
            markerEnd={`url(#${done ? "a2ok" : "a2"})`}
            style={{ transition: "stroke 0.4s" }} />
        );
      })}

      {/* Stage labels row 1 */}
      <text x="320" y="22" textAnchor="middle" fontSize={9} fill="#374151" fontFamily="monospace" letterSpacing={2}>BOOT CHAIN</text>
      <text x="200" y="195" textAnchor="middle" fontSize={9} fill="#374151" fontFamily="monospace" letterSpacing={2}>ATTESTATION</text>

      {/* Nodes */}
      {nodes.map((n) => {
        const active = n.stage === currentStage;
        const done = n.stage < currentStage;
        const fail = done && buildStages(scenario, FIRMWARES[0]).find(s => s.id === n.stage)?.fail;
        const color = active ? activePhaseColors[n.stage] : done ? (fail ? "#7f1d1d" : phaseColors[n.stage]) : "#111827";
        const border = active ? activePhaseColors[n.stage] : done ? (fail ? "#ef4444" : "#22c55e") : "#1f2937";
        return (
          <g key={n.stage}>
            <rect x={n.x} y={n.y} width={n.w} height={n.h} rx={6}
              fill={color} stroke={border} strokeWidth={active ? 1.5 : 1}
              style={{ transition: "fill 0.4s, stroke 0.4s" }} />
            <text x={n.x + n.w / 2} y={n.y + 15} textAnchor="middle"
              fontSize={11} fill={active ? "#fff" : done ? "#d1d5db" : "#374151"}
              fontFamily="monospace" fontWeight={active ? 700 : 400}
              style={{ transition: "fill 0.3s" }}>{n.label}</text>
            <text x={n.x + n.w / 2} y={n.y + 28} textAnchor="middle"
              fontSize={9} fill={active ? "#93c5fd" : done ? "#6b7280" : "#1f2937"}
              fontFamily="monospace"
              style={{ transition: "fill 0.3s" }}>{n.sub}</text>
          </g>
        );
      })}
    </svg>
  );
}

// ─── Main App ──────────────────────────────────────────────────────────────────
export default function App() {
  const [scenario, setScenario] = useState("success");
  const [fwIdx, setFwIdx] = useState(0);
  const [running, setRunning] = useState(false);
  const [currentStage, setCurrentStage] = useState(-1);
  const [speed, setSpeed] = useState(1200);
  const fw = FIRMWARES[fwIdx];
  const stages = buildStages(scenario, fw);
  const timerRef = useRef(null);
  const stageRef = useRef(currentStage);
  stageRef.current = currentStage;

  const stop = useCallback(() => {
    clearTimeout(timerRef.current);
    setRunning(false);
  }, []);

  const reset = useCallback(() => {
    stop();
    setCurrentStage(-1);
  }, [stop]);

  const advance = useCallback(() => {
    setCurrentStage(prev => {
      const next = prev + 1;
      if (next >= stages.length) {
        setRunning(false);
        return prev;
      }
      // If this stage fails, stop auto-advance after a beat
      if (stages[next]?.fail) {
        setTimeout(() => setRunning(false), speed + 400);
      }
      return next;
    });
  }, [stages, speed]);

  useEffect(() => {
    if (running) {
      timerRef.current = setTimeout(() => {
        advance();
        // If we're still running after advance, schedule next
        setRunning(r => {
          if (r) timerRef.current = setTimeout(advance, speed);
          return r;
        });
      }, speed);
    }
    return () => clearTimeout(timerRef.current);
  }, [running, currentStage, advance, speed]);

  const startRun = () => {
    reset();
    setTimeout(() => {
      setRunning(true);
    }, 100);
  };

  useEffect(() => {
    if (running) {
      const tick = () => {
        setCurrentStage(prev => {
          const next = prev + 1;
          if (next >= stages.length) { setRunning(false); return prev; }
          return next;
        });
      };
      timerRef.current = setInterval(tick, speed);
      return () => clearInterval(timerRef.current);
    }
  }, [running, speed, stages.length]);

  const finalStatus = currentStage >= stages.length - 1
    ? stages.every(s => !s.fail) ? "TRUSTED" : "BLOCKED"
    : null;

  return (
    <div style={{
      minHeight: "100vh",
      background: "#030712",
      color: "#e2e8f0",
      fontFamily: "'Courier New', Courier, monospace",
      padding: 0,
    }}>
      {/* Top header */}
      <div style={{
        borderBottom: "1px solid #0f172a",
        padding: "14px 20px",
        display: "flex", alignItems: "center", gap: 14,
        background: "#050c18",
      }}>
        <div style={{
          fontSize: 9, letterSpacing: 3, color: "#22c55e",
          padding: "3px 10px", borderRadius: 3,
          background: "rgba(34,197,94,0.12)", border: "1px solid rgba(34,197,94,0.3)",
          fontFamily: "monospace",
        }}>SECURE BOOT</div>
        <div style={{ fontSize: 15, fontWeight: 700, color: "#f1f5f9", letterSpacing: 0.5 }}>
          IoT Secure Boot Simulator
        </div>
        <div style={{ flex: 1 }} />
        <div style={{ fontSize: 10, color: "#374151" }}>
          CS Project — Cyber Security Domain
        </div>
      </div>

      <div style={{ display: "flex", minHeight: "calc(100vh - 53px)" }}>

        {/* ── Left panel: Controls ── */}
        <div style={{
          width: 240, borderRight: "1px solid #0f172a",
          padding: 16, flexShrink: 0,
          background: "#050c18",
          display: "flex", flexDirection: "column", gap: 18,
        }}>
          {/* Scenario picker */}
          <div>
            <div style={{ fontSize: 9, letterSpacing: 2, color: "#374151", marginBottom: 8, fontFamily: "monospace" }}>ATTACK SCENARIO</div>
            {Object.entries(SCENARIOS).map(([key, s]) => (
              <div
                key={key}
                onClick={() => { setScenario(key); reset(); }}
                style={{
                  padding: "9px 11px", borderRadius: 7, marginBottom: 5, cursor: "pointer",
                  border: `1px solid ${scenario === key ? s.color + "60" : "#0f172a"}`,
                  background: scenario === key ? `${s.color}12` : "transparent",
                  transition: "all 0.2s",
                }}
              >
                <div style={{ fontSize: 12, fontWeight: 600, color: scenario === key ? s.color : "#4b5563", fontFamily: "monospace" }}>
                  {s.label}
                </div>
                <div style={{ fontSize: 10, color: "#374151", marginTop: 2, lineHeight: 1.4 }}>{s.desc}</div>
              </div>
            ))}
          </div>

          {/* Firmware picker */}
          <div>
            <div style={{ fontSize: 9, letterSpacing: 2, color: "#374151", marginBottom: 8, fontFamily: "monospace" }}>FIRMWARE IMAGE</div>
            {FIRMWARES.map((f, i) => (
              <div
                key={f.id}
                onClick={() => { setFwIdx(i); reset(); }}
                style={{
                  padding: "8px 11px", borderRadius: 7, marginBottom: 5, cursor: "pointer",
                  border: `1px solid ${fwIdx === i ? "#2563eb60" : "#0f172a"}`,
                  background: fwIdx === i ? "rgba(37,99,235,0.1)" : "transparent",
                  transition: "all 0.2s",
                }}
              >
                <div style={{ fontSize: 11, color: fwIdx === i ? "#60a5fa" : "#4b5563", fontFamily: "monospace" }}>{f.name}</div>
                <div style={{ fontSize: 9, color: "#374151", marginTop: 2 }}>{f.version} · {f.size}</div>
              </div>
            ))}
          </div>

          {/* Speed */}
          <div>
            <div style={{ fontSize: 9, letterSpacing: 2, color: "#374151", marginBottom: 8, fontFamily: "monospace" }}>
              AUTO-ADVANCE SPEED
            </div>
            <input
              type="range" min={400} max={2400} step={200} value={speed}
              onChange={e => setSpeed(Number(e.target.value))}
              style={{ width: "100%", accentColor: "#22c55e" }}
            />
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 9, color: "#374151", marginTop: 3 }}>
              <span>Fast</span><span>{(speed/1000).toFixed(1)}s</span><span>Slow</span>
            </div>
          </div>

          {/* Control buttons */}
          <div style={{ display: "flex", flexDirection: "column", gap: 7, marginTop: "auto" }}>
            <button
              onClick={startRun}
              disabled={running}
              style={{
                padding: "10px 0", borderRadius: 7, fontFamily: "monospace", fontSize: 12, fontWeight: 700,
                background: running ? "rgba(34,197,94,0.06)" : "rgba(34,197,94,0.15)",
                border: "1px solid rgba(34,197,94,0.4)", color: running ? "#374151" : "#22c55e",
                cursor: running ? "not-allowed" : "pointer", letterSpacing: 1,
              }}
            >▶ RUN SIMULATION</button>
            <button
              onClick={stop}
              disabled={!running}
              style={{
                padding: "8px 0", borderRadius: 7, fontFamily: "monospace", fontSize: 11,
                background: "transparent", border: "1px solid #1f2937",
                color: running ? "#6b7280" : "#1f2937", cursor: running ? "pointer" : "not-allowed", letterSpacing: 1,
              }}
            >⏸ PAUSE</button>
            <button
              onClick={reset}
              style={{
                padding: "8px 0", borderRadius: 7, fontFamily: "monospace", fontSize: 11,
                background: "transparent", border: "1px solid #1f2937",
                color: "#6b7280", cursor: "pointer", letterSpacing: 1,
              }}
            >↺ RESET</button>

            {/* Manual step */}
            <button
              onClick={() => {
                if (!running) {
                  setCurrentStage(prev => Math.min(prev + 1, stages.length - 1));
                }
              }}
              disabled={running || currentStage >= stages.length - 1}
              style={{
                padding: "8px 0", borderRadius: 7, fontFamily: "monospace", fontSize: 11,
                background: "transparent", border: "1px solid #1e3a5f",
                color: running || currentStage >= stages.length - 1 ? "#1f2937" : "#60a5fa",
                cursor: running || currentStage >= stages.length - 1 ? "not-allowed" : "pointer", letterSpacing: 1,
              }}
            >▸ STEP FORWARD</button>
          </div>
        </div>

        {/* ── Center: Main content ── */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>

          {/* Architecture diagram */}
          <div style={{
            borderBottom: "1px solid #0f172a",
            padding: "14px 20px",
            background: "#07111f",
          }}>
            <div style={{ fontSize: 9, letterSpacing: 2, color: "#374151", marginBottom: 10, fontFamily: "monospace" }}>
              CHAIN OF TRUST — EXECUTION FLOW
            </div>
            <ArchDiagram currentStage={currentStage} scenario={scenario} />
          </div>

          {/* Status bar */}
          <div style={{
            padding: "10px 20px",
            borderBottom: "1px solid #0f172a",
            display: "flex", alignItems: "center", gap: 14,
            background: "#050c18",
          }}>
            <div style={{ fontSize: 11, color: "#374151", fontFamily: "monospace" }}>
              STAGE: <span style={{ color: currentStage >= 0 ? "#60a5fa" : "#1f2937" }}>
                {currentStage >= 0 ? `${currentStage + 1} / ${stages.length}` : "—"}
              </span>
            </div>
            <div style={{ width: 1, height: 14, background: "#0f172a" }} />
            <div style={{ fontSize: 11, color: "#374151", fontFamily: "monospace" }}>
              FIRMWARE: <span style={{ color: "#86efac" }}>{fw.name} {fw.version}</span>
            </div>
            <div style={{ width: 1, height: 14, background: "#0f172a" }} />
            <div style={{ fontSize: 11, color: "#374151", fontFamily: "monospace" }}>
              SCENARIO: <span style={{ color: SCENARIOS[scenario].color }}>{SCENARIOS[scenario].label}</span>
            </div>
            <div style={{ flex: 1 }} />
            {running && (
              <div style={{ fontSize: 10, color: "#22c55e", letterSpacing: 1, fontFamily: "monospace" }}>
                ● EXECUTING
              </div>
            )}
            {finalStatus && (
              <div style={{
                padding: "4px 14px", borderRadius: 5, fontFamily: "monospace", fontSize: 11, fontWeight: 700, letterSpacing: 1,
                background: finalStatus === "TRUSTED" ? "rgba(34,197,94,0.15)" : "rgba(239,68,68,0.15)",
                border: `1px solid ${finalStatus === "TRUSTED" ? "rgba(34,197,94,0.4)" : "rgba(239,68,68,0.4)"}`,
                color: finalStatus === "TRUSTED" ? "#22c55e" : "#ef4444",
              }}>
                {finalStatus === "TRUSTED" ? "✓ DEVICE TRUSTED" : "✗ BOOT BLOCKED"}
              </div>
            )}
          </div>

          {/* Stage list */}
          <div style={{ flex: 1, overflow: "auto", padding: "16px 20px" }}>
            {stages.map((s, i) => (
              <StageCard
                key={`${scenario}-${s.id}`}
                stage={s}
                active={i === currentStage}
                done={i < currentStage}
                current={i === currentStage}
              />
            ))}

            {/* Final result banner */}
            {finalStatus && (
              <div style={{
                marginTop: 16, padding: "18px 20px", borderRadius: 10,
                background: finalStatus === "TRUSTED" ? "rgba(34,197,94,0.08)" : "rgba(239,68,68,0.08)",
                border: `1px solid ${finalStatus === "TRUSTED" ? "rgba(34,197,94,0.3)" : "rgba(239,68,68,0.3)"}`,
                display: "flex", alignItems: "center", gap: 16,
              }}>
                <div style={{ fontSize: 36 }}>{finalStatus === "TRUSTED" ? "🔒" : "🚨"}</div>
                <div>
                  <div style={{
                    fontSize: 15, fontWeight: 700, fontFamily: "monospace", letterSpacing: 1,
                    color: finalStatus === "TRUSTED" ? "#22c55e" : "#ef4444",
                  }}>
                    {finalStatus === "TRUSTED" ? "SECURE BOOT COMPLETE" : "BOOT SEQUENCE ABORTED"}
                  </div>
                  <div style={{ fontSize: 12, color: "#6b7280", marginTop: 4 }}>
                    {finalStatus === "TRUSTED"
                      ? `Device ${fw.name} successfully booted with verified firmware ${fw.version}. Remote attestation accepted. Network access granted.`
                      : `Security violation detected during ${SCENARIOS[scenario].label.toLowerCase()}. Device halted. Keys erased. Security team alerted.`
                    }
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* ── Right panel: Security concepts ── */}
        <div style={{
          width: 210, borderLeft: "1px solid #0f172a",
          padding: 16, flexShrink: 0,
          background: "#050c18",
          overflow: "auto",
        }}>
          <div style={{ fontSize: 9, letterSpacing: 2, color: "#374151", marginBottom: 12, fontFamily: "monospace" }}>SECURITY CONCEPTS</div>

          {[
            { title: "Chain of Trust", color: "#22c55e", desc: "Each stage cryptographically verifies the next. Compromise at any stage halts the entire chain." },
            { title: "Root of Trust", color: "#60a5fa", desc: "eFuse-burned key hash that is physically unmodifiable. The trust anchor of the entire system." },
            { title: "ECDSA-P256", color: "#c084fc", desc: "Elliptic curve digital signatures. Manufacturer's private key signs firmware; device verifies with public key." },
            { title: "Rollback Protection", color: "#fb923c", desc: "Monotonic hardware counter (can only increment) prevents downgrade to vulnerable old firmware." },
            { title: "Remote Attestation", color: "#22d3ee", desc: "Device proves its exact boot state to a cloud server using a TPM-signed measurement report." },
            { title: "TrustZone / TPM", color: "#a3e635", desc: "Isolated hardware secure enclave. Keys never leave hardware. Measurement registers (PCRs) can't be faked." },
          ].map(c => (
            <div key={c.title} style={{
              marginBottom: 12, padding: "10px 11px", borderRadius: 7,
              background: "rgba(255,255,255,0.02)", border: "1px solid #0f172a",
            }}>
              <div style={{ fontSize: 11, fontWeight: 700, color: c.color, fontFamily: "monospace", marginBottom: 4 }}>{c.title}</div>
              <div style={{ fontSize: 10, color: "#4b5563", lineHeight: 1.6 }}>{c.desc}</div>
            </div>
          ))}

          <div style={{ marginTop: 8 }}>
            <div style={{ fontSize: 9, letterSpacing: 2, color: "#374151", marginBottom: 10, fontFamily: "monospace" }}>TECH STACK</div>
            {[
              ["Bootloader", "MCUboot / U-Boot"],
              ["Crypto", "mbedTLS / WolfSSL"],
              ["HW RoT", "TPM 2.0 / eFuse"],
              ["RTOS", "FreeRTOS / Zephyr"],
              ["Signing", "imgtool + OpenSSL"],
              ["Attestation", "FastAPI + mTLS"],
            ].map(([l, v]) => (
              <div key={l} style={{ display: "flex", justifyContent: "space-between", marginBottom: 6, fontSize: 10 }}>
                <span style={{ color: "#374151" }}>{l}</span>
                <span style={{ color: "#60a5fa", fontFamily: "monospace" }}>{v}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}


