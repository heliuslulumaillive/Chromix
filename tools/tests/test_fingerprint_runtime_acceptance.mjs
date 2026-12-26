import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { referenceAcceptanceProbe, validateReferenceAcceptance } from "../fingerprint_reference_acceptance.mjs";
import { audioAcceptanceProbe, validateAudioAcceptance } from "../fingerprint_audio_acceptance.mjs";
import { fontAcceptanceProbe, validateFontAcceptance } from "../fingerprint_font_acceptance.mjs";
import { summarizePositiveAcceptance, verifyResults, scenarios, BASIC_SCENARIOS, POSITIVE_GROUPS } from "../verify_fingerprint_modes_runtime.mjs";

import { emptyBoxesPreserved, validStorageQuota } from "../verify_fingerprint_modes_runtime.mjs";

test("zero-area controls reject missing samples and either positive dimension", () => {
  const empty = Array.from({length:5}, () => ({width:0,height:0}));
  assert.ok(emptyBoxesPreserved(empty));
  assert.equal(emptyBoxesPreserved(empty.slice(1)), false);
  for (const field of ["width", "height"]) {
    for (let i = 0; i < empty.length; ++i) {
      const changed = structuredClone(empty);
      changed[i][field] = 0.001;
      assert.equal(emptyBoxesPreserved(changed), false);
    }
  }
});

test("storage quota is opt-in, with a separate explicit 64 MiB control", () => {
  const native = { bytes: 100 * 1024 ** 3, switches: [] };
  const flags = scenarios().find(s => s.id === "memory_custom").flags;
  assert.ok(flags.includes("--fingerprint-storage-quota=64"));
  for (const id of ["all_native", "native_off_control"]) {
    assert.ok(validStorageQuota(id, native));
    assert.equal(validStorageQuota(id, { ...native, switches: ["--uxr-storage-quota=102400"] }), false);
    assert.equal(validStorageQuota(id, { ...native, bytes: 0 }), false);
  }
  const explicit = { bytes: 64 * 1048576, switches: ["--uxr-storage-quota=64", "--fingerprint-storage-quota=64"] };
  assert.ok(validStorageQuota("memory_custom", explicit));
  assert.equal(validStorageQuota("memory_custom", { ...explicit, bytes: native.bytes }), false);
  assert.equal(validStorageQuota("memory_custom", { ...explicit, switches: [] }), false);
});

const oracle = JSON.parse(fs.readFileSync(new URL("./fixtures/fingerprint-runtime-v1/positive-oracles.json", import.meta.url)));
const clone = value => JSON.parse(JSON.stringify(value));
function referenceFixture() {
  const original = { version: 1, text: [], offset: [], cssPlatformFonts: {} };
  const changed = { version: 1, text: [], cssPlatformFonts: {} };
  for (const row of oracle.cloakTextWindows) {
    const nodeId = `reference-text-${row.index}`;
    const metrics = { ...row.expected };
    delete metrics.emHeightAscent; delete metrics.emHeightDescent;
    original.text.push({ index: row.index, nodeId, font: row.font,
      metrics: { ...metrics, fontBoundingBoxAscent: metrics.fontBoundingBoxAscent + 1 } });
    changed.text.push({ index: row.index, nodeId, font: row.font, metrics, repeat: { ...metrics } });
    original.cssPlatformFonts[nodeId] = { fonts: [{ familyName: row.family, glyphCount: row.text.length, isCustomFont: false }] };
    changed.cssPlatformFonts[nodeId] = clone(original.cssPlatformFonts[nodeId]);
  }
  for (const [width, height] of [[120, 80], [50, 50]]) {
    const first = { offsetWidth: width, offsetHeight: height, clientWidth: width, clientHeight: height,
      rectWidth: width, rectHeight: height };
    original.offset.push({ width, height, first, repeat: { ...first } });
  }
  const offset = clone(original.offset);
  offset[0].first.offsetWidth += 40; offset[0].first.offsetHeight -= 28;
  offset[0].repeat = { ...offset[0].first };
  const local = oracle.cloakVoicesWindowsByLocale["zh-CN"].filter(v => v.localService).map((v, index) => ({
    ...v, voiceURI: v.name, default: index === 0,
  }));
  original.voices = { supported: true, settled: true, values: local };
  const voice = values => ({ supported: true, settled: true, values, events: 1, emptyWaitCompleted: values.length === 0 });
  return {
    all_native: { extra: { reference: original } },
    cloak_text_positive: { extra: { reference: changed } },
    cloak_offset: { extra: { reference: { offset } } },
    cloak_voices: { flags: ["--fingerprint-locale=zh-CN"], voice_oracle_locale: "zh-CN",
      extra: { reference: { voices: voice(clone(local)) } } },
    cloak_voices_no_local: { flags: ["--fingerprint-locale=zh-CN"], voice_oracle_locale: "zh-CN",
      extra: { reference: { voices: voice([]) } } },
  };
}
test("captured reference positives require observable output, real glyph family, exact locale and local filtering", () => {
  const value = validateReferenceAcceptance(referenceFixture(), oracle);
  assert.ok(value.checks.length > 10);
  assert.ok(value.checks.every(c => c.passed));
  assert.deepEqual(Object.values(value.positive_acceptance).map(v => v.status), ["observed_pass", "observed_pass", "observed_pass"]);
});
test("a stable no-op cannot pass an eligible text reference", () => {
  const record = referenceFixture();
  const row = record.cloak_text_positive.extra.reference.text[0];
  row.metrics.fontBoundingBoxAscent += 1; row.repeat = { ...row.metrics };
  assert.equal(validateReferenceAcceptance(record, oracle).positive_acceptance.cloak_text.status, "failed");
});
test("unexposed internal text fields do not fabricate an observable replacement", () => {
  const record = referenceFixture();
  record.all_native.extra.reference.text = clone(record.cloak_text_positive.extra.reference.text);
  const result = validateReferenceAcceptance(record, oracle);
  assert.equal(result.positive_acceptance.cloak_text.status, "not_tested");
  assert.equal(result.positive_acceptance.cloak_text.eligible_count, 0);
});
test("different native glyph families cannot make a strict text row eligible", () => {
  const record = referenceFixture();
  for (const value of Object.values(record.all_native.extra.reference.cssPlatformFonts)) value.fonts[0].familyName = "Native fallback";
  const result = validateReferenceAcceptance(record, oracle);
  assert.equal(result.positive_acceptance.cloak_text.status, "not_tested");
});
test("empty voice snapshots, mismatched capture locale and missing targets cannot pass", () => {
  let record = referenceFixture();
  record.all_native.extra.reference.voices.values = [];
  assert.equal(validateReferenceAcceptance(record, oracle).positive_acceptance.cloak_voices.status, "not_tested");
  record = referenceFixture(); record.cloak_voices.voice_oracle_locale = "unsupported";
  assert.equal(validateReferenceAcceptance(record, oracle).positive_acceptance.cloak_voices.status, "failed");
  record = referenceFixture(); record.cloak_voices_no_local.extra.reference.voices.values =
    clone(record.all_native.extra.reference.voices.values);
  assert.equal(validateReferenceAcceptance(record, oracle).positive_acceptance.cloak_voices.status, "failed");
  record = referenceFixture(); record.cloak_voices_no_local.extra.reference.voices.events = 0;
  assert.equal(validateReferenceAcceptance(record, oracle).positive_acceptance.cloak_voices.status, "failed");
});
test("offset bounds and actual unchanged layout are required", () => {
  const record = referenceFixture();
  record.cloak_offset.extra.reference.offset[1].first.offsetWidth++;
  assert.equal(validateReferenceAcceptance(record, oracle).positive_acceptance.cloak_offset.status, "failed");
});
test("a partial report cannot become full by counting an unrelated positive", () => {
  const actual = [{ scenario: "audio_native_macos", name: "match_5000_native_reference_bytes", passed: true, acceptance_group: "native_audio" }];
  const missing = [{ scenario: "audio_native_macos", name: "match_1000_native_reference_bytes", reason: "Native PCM mismatch", acceptance_group: "native_audio" }];
  const result = summarizePositiveAcceptance(actual, missing);
  assert.equal(result.positive_acceptance.native_audio.status, "not_tested");
  assert.equal(result.full_strategy_acceptance, false);
  assert.equal(result.partial, true);
  actual[0].passed = false;
  assert.equal(summarizePositiveAcceptance(actual, missing).positive_acceptance.native_audio.status, "failed");
});
test("optional text candidates do not erase a genuine distinguishable hit", () => {
  const actual = [{ scenario: "cloak_text_positive", name: "text_reference_100_eligible_replacement", passed: true, acceptance_group: "cloak_text" }];
  const missing = [{ scenario: "cloak_text_positive", name: "text_reference_233", reason: "Different font", acceptance_group: "cloak_text", optional_candidate: true }];
  assert.equal(summarizePositiveAcceptance(actual, missing).positive_acceptance.cloak_text.status, "observed_pass");
});
test("empty font/audio evidence is explicitly untested, never a positive", () => {
  for (const value of [validateAudioAcceptance({}, oracle), validateFontAcceptance({})]) {
    assert.ok(Object.values(value.positive_acceptance).every(v => v.status === "not_tested"));
    assert.ok(value.not_tested.length > 0);
    assert.equal(value.checks.length, 0);
  }
});
test("browser entrypoints serialize without importing Node helpers", () => {
  for (const fn of [referenceAcceptanceProbe, audioAcceptanceProbe, fontAcceptanceProbe])
    assert.equal(typeof new vm.Script(`(${fn.toString()})`).runInNewContext({}), "function");
});
test("the bounded matrix has distinct scenes and uses basic probes for independent additions", () => {
  const matrix = scenarios();
  assert.equal(matrix.length, 30);
  assert.equal(new Set(matrix.map(s => s.id)).size, matrix.length);
  assert.equal(BASIC_SCENARIOS.size, 19);
  const fonts = matrix.filter(s => s.id.startsWith("fonts_"));
  assert.deepEqual(fonts.map(s => s.id), ["fonts_native10026", "fonts_allowlists", "fonts_empty"]);
  assert.ok(fonts.every(s => BASIC_SCENARIOS.has(s.id) && s.flags.includes("--fingerprint-fonts-mode=native")));
  assert.ok(matrix.every(s => !s.flags.some(flag => /-fonts-(mode-seed|amount|experimental-packages|resources-dir)=/.test(flag))));
  assert.ok(fonts[1].flags.includes("--fingerprint-fonts-allowlist=Arial,Consolas"));
  assert.ok(fonts[1].flags.includes("--fingerprint-fonts-local-allowlist=Arial"));
  assert.ok(fonts[2].flags.includes("--fingerprint-fonts-allowlist="));
  assert.equal(POSITIVE_GROUPS.length, 25);
  assert.ok(POSITIVE_GROUPS.includes("native_fonts") && POSITIVE_GROUPS.includes("font_allowlists"));
  assert.ok(!POSITIVE_GROUPS.includes("shard_fonts"));
  assert.ok(matrix.filter(s => BASIC_SCENARIOS.has(s.id)).every(s => s.flags.includes("--fingerprint-canvas-mode=native") || s.flags.includes("--fingerprint=off")));
  assert.equal(BASIC_SCENARIOS.has("canvas_shardx"), false);
  assert.equal(BASIC_SCENARIOS.has("webgl_shardx"), false);
});
test("repaired Shard WebGL requires positive sparse noise, stable coordinates and matching export", () => {
  const mask = oracle.shardWebGL.xor1_byte_offsets;
  assert.equal(mask.length, 52);
  assert.equal(new Set(mask).size, 52);
  assert.ok(mask.every(i => Number.isInteger(i) && i >= 0 && i < 16384 && i % 4 !== 3));
  assert.equal(oracle.audioReferencePairs.length, 3);
  assert.equal(oracle.cloakTextWindows.length, 11);
  const native = Buffer.alloc(16384);
  for (let p = 0; p < 4096; p++) native.set([(p*7)%180+20, (p*11)%180+20, (p*13)%180+20, 255], p * 4);
  const noised = Buffer.from(native);
  // Independent invariant fixture, deliberately not a copy of the new PRNG.
  noised[0] ^= 1;
  noised[(13 * 64 + 11) * 4 + 1] ^= 1;
  noised[(63 * 64 + 63) * 4 + 2] ^= 1;
  const crop = Buffer.alloc(18 * 16 * 4);
  for (let y = 0; y < 16; y++) noised.copy(crop, y * 18 * 4, ((13+y)*64+11)*4, ((13+y)*64+29)*4);
  const header = Buffer.alloc(13); header.writeUInt32BE(64); header.writeUInt32BE(64, 4); header[8] = 8; header[9] = 6;
  const chunk = (name, data) => { const b = Buffer.alloc(data.length + 12); b.writeUInt32BE(data.length); b.write(name, 4); data.copy(b, 8); return b; };
  const scanlines = Buffer.alloc(64 * 257);
  for (let y = 0; y < 64; y++) noised.copy(scanlines, y * 257 + 1, (63-y) * 256, (64-y) * 256);
  const png = Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", header),
    chunk("IDAT", zlib.deflateSync(scanlines)), chunk("IEND", Buffer.alloc(0))]).toString("base64");
  const gl = data => ({ supported: true, full: data.toString("base64"), repeat: data.toString("base64"),
    crop: crop.toString("base64"), png, readError: 0, negative: { webgl2Enum: 1280 } });
  const base = { id: "all_native", probe: { webgl: { webgl: gl(native), webgl2: gl(native) } } };
  const target = { id: "webgl_shardx", probe: { webgl: { webgl: gl(noised), webgl2: gl(noised) } } };
  const semantic = JSON.parse(execFileSync(process.env.PYTHON || "python", ["-B", "-X", "utf8", "-c",
    "import json; from tools.tests.pixel_semantics_fixtures import pixel_fixture; print(json.dumps({k:pixel_fixture(k) for k in ['all_native','webgl_shardx']}))"],
    {cwd:fileURLToPath(new URL("../..",import.meta.url)),encoding:"utf8",maxBuffer:4*1024*1024}));
  base.extra = {pixel_semantics:semantic.all_native}; target.extra = {pixel_semantics:semantic.webgl_shardx};
  const result = verifyResults([base, target], false, oracle);
  assert.equal(result.positive_acceptance.shard_webgl.status, "observed_pass");
  target.probe.webgl.webgl.crop = Buffer.alloc(crop.length).toString("base64");
  assert.equal(verifyResults([base, target], false, oracle).positive_acceptance.shard_webgl.status, "failed");
  target.probe.webgl.webgl.crop = crop.toString("base64");
  target.probe.webgl.webgl.full = native.toString("base64");
  assert.equal(verifyResults([base, target], false, oracle).positive_acceptance.shard_webgl.status, "failed");
});

test("native retirement replacements require real matching observations",async()=>{
  const {validateNativeSurfaceResults,retirementCases,scenarios}=await import('../verify_fingerprint_modes_runtime.mjs');
  const local={supported:true,entries:[{family:'Arial',loaded:true,status:'loaded'},{family:'DefinitelyAbsentFontXYZ',loaded:false,error:{name:'NetworkError'}}]};
  const fonts={version:1,windowLocal:structuredClone(local),workerLocal:structuredClone(local),iframeLocal:structuredClone(local),localFonts:{supported:true,records:[{family:'Arial',postscriptName:'ArialMT',fullName:'Arial',style:'Regular'}]},cssNodes:[{nodeId:'font1',family:'Arial',width:12,downloaded:false}],cssPlatformFonts:{font1:{fonts:[{familyName:'Arial',glyphCount:3}]}},ownedFont:{loaded:true,width:16,cssWidth:16}};
  const audio={version:1,referenceCases:[['match_5000',5000],['match_1000',1000],['match_44100',44100]].map(([id,length])=>({id,spec:{id,length},sampleRate:44100,numberOfChannels:1,length,byteLength:length*4,sha256:'a'.repeat(64),copySha256:'a'.repeat(64),state:'closed'}))};
  const fixture=()=>({all_native:{extra:{fonts:structuredClone(fonts),audio:structuredClone(audio)}},fonts_native10026:{extra:{fonts:structuredClone(fonts)}},audio_native_macos:{extra:{audio:structuredClone(audio)}}});
  const valid=validateNativeSurfaceResults(fixture());assert.equal(valid.not_tested.length,0);assert.ok(valid.checks.length>=10&&valid.checks.every(row=>row.passed));
  for(const mutate of [r=>delete r.fonts_native10026.extra.fonts,r=>r.fonts_native10026.extra.fonts.workerLocal.entries[0].loaded=false,r=>r.fonts_native10026.extra.fonts.localFonts.records.pop(),r=>r.audio_native_macos.extra.audio.referenceCases[0].sha256='b'.repeat(64),r=>r.audio_native_macos.extra.audio.referenceCases.pop()]){
    const records=fixture();mutate(records);assert.ok(validateNativeSurfaceResults(records).checks.some(row=>!row.passed));
  }
  const nativeChecks = valid.checks.filter(row => row.scenario === "fonts_native10026").map(row => row.name);
  for (const name of ["windowLocal_native_parity", "workerLocal_native_parity", "iframeLocal_native_parity",
                     "query_native_metadata", "css_native_families", "downloaded_native_font"]) {
    assert.equal(nativeChecks.filter(actual => actual === name).length, 1);
  }
  const rejected = retirementCases();
  assert.equal(rejected.length, 53);
  assert.equal(new Set(rejected.map(row => row.id)).size, rejected.length);
  const byArg = new Map(rejected.map(row => [row.argument, row.diagnostic]));
  assert.equal(byArg.size, rejected.length);
  for (const prefix of ["fingerprint", "uxr"]) {
    for (const surface of ["text", "rects", "sensors", "offset", "voices", "fonts"]) {
      const arg = prefix + "-" + surface + "-mode=" + (surface === "fonts" ? "shardx" : "chromix");
      assert.equal(byArg.get("--" + arg), "Unsupported Lite surface mode: " + arg);
    }
    for (const spec of ["fonts-mode-seed=42", "fonts-amount=0", "fonts-experimental-packages=1", "hdr=native"]) {
      const arg = prefix + "-" + spec;
      assert.equal(byArg.get("--" + arg), "Retired Lite kernel switch: " + arg.split("=")[0]);
    }
  }
  assert.equal(byArg.get("--uxr-fonts-resources-dir=legacy-fonts"),
    "Retired Lite kernel switch: uxr-fonts-resources-dir without uxr-fonts-catalog-dir");
  assert.equal(byArg.get("--uxr-voices=true"), "Retired Lite kernel switch: uxr-voices");
  assert.ok(!rejected.some(row => /sapi-voices|voices-mode-(sapi|locale)|fonts-(local-)?allowlist/.test(row.argument)));
  assert.ok(rejected.some(row=>row.argument==='--uxr-canvas-bridge-unsafe=false'));
  assert.ok(scenarios().every(row=>!row.flags.some(flag=>/^--(?:fingerprint|uxr)-(?:fonts|audio|media)-mode=(?:chromix|cloak)$/.test(flag))));
});
