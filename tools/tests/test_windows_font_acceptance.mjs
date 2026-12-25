import test from 'node:test';
import assert from 'node:assert/strict';
import {validateFontAcceptance, nativeFontGlyphMatches} from '../fingerprint_font_acceptance.mjs';

const families = ['Arial', 'Consolas', 'Times New Roman', 'Segoe UI Light'];
const available = family => ({family, loaded: true, status: 'loaded'});
const absent = family => ({family, loaded: false, error: {name: 'NetworkError'}});
const metadata = family => ({family, fullName: family, postscriptName: family + '-Regular', style: 'Regular'});

function probe(localFamilies, cssFamilies) {
  const entries = [...families, 'DefinitelyAbsentFontXYZ'].map(family =>
    localFamilies.includes(family) ? available(family) : absent(family));
  const cssNodes = families.map((family, index) => ({family, nodeId: 'font' + index, width: 32, height: 32}));
  const cssPlatformFonts = Object.fromEntries(cssNodes.map(({family, nodeId}) =>
    [nodeId, {fonts: cssFamilies.length ? [{
      familyName: cssFamilies.includes(family) ? family : cssFamilies[0], glyphCount: 8,
    }] : []}]));
  return {version: 1, windowLocal: {supported: true, entries: structuredClone(entries)},
    workerLocal: {supported: true, entries: structuredClone(entries)},
    localFonts: {supported: true, records: localFamilies.map(metadata)},
    cssNodes, cssPlatformFonts, ownedFont: {loaded: true, width: 16, cssWidth: 16}};
}

function records() {
  return {
    all_native: {extra: {fonts: probe(families, families)}},
    fonts_allowlists: {extra: {fonts: probe(['Arial'], ['Arial', 'Consolas'])}},
    fonts_empty: {extra: {fonts: probe([], [])}},
  };
}
const status = rows => validateFontAcceptance(rows).positive_acceptance.font_allowlists.status;

test('general and local lists intersect while CSS retains the general pool', () => {
  const result = validateFontAcceptance(records());
  assert.equal(result.positive_acceptance.font_allowlists.status, 'observed_pass');
  for (const name of ['css:Consolas:retained', 'windowLocal:Consolas:blocked',
                      'workerLocal:Consolas:blocked', 'localFonts:Consolas:blocked', 'css:Arial:retained']) {
    assert.ok(result.checks.some(c => c.scenario === 'fonts_allowlists' && c.name === name && c.passed));
  }
  assert.ok(result.checks.some(c => c.scenario === 'fonts_empty' && c.name === 'css:Arial:blocked' && c.passed));
});

test('a missing scenario or a no-op allowlist cannot pass', () => {
  for (const id of ['fonts_allowlists', 'fonts_empty']) {
    const missing = records();
    delete missing[id];
    assert.equal(status(missing), 'failed');
    const noOp = records();
    noOp[id] = structuredClone(noOp.all_native);
    assert.equal(status(noOp), 'failed');
  }
});

test('native font identities and restrictions are checked in each channel', () => {
  for (const mutate of [
    p => p.windowLocal.entries[1] = available('Consolas'),
    p => p.workerLocal.entries[0] = absent('Arial'),
    p => p.workerLocal.entries[1].error.name = 'TimeoutError',
    p => p.localFonts.records.push(metadata('Consolas')),
    p => p.localFonts.records[0].style = 'Synthetic',
    p => p.cssPlatformFonts.font1.fonts[0].familyName = 'Arial',
    p => p.cssPlatformFonts.font2.fonts[0].familyName = 'Times New Roman',
  ]) {
    const rows = records();
    mutate(rows.fonts_allowlists.extra.fonts);
    assert.equal(status(rows), 'failed');
  }
});

test('empty list blocks native families, including query access, and preserves URL fonts', () => {
  for (const mutate of [
    p => p.windowLocal.entries[0] = available('Arial'),
    p => p.workerLocal.entries[0] = available('Arial'),
    p => p.localFonts.records.push(metadata('Arial')),
    p => p.localFonts.error = {name: 'NotAllowedError'},
    p => p.cssPlatformFonts.font0.fonts.push({familyName: 'Arial', glyphCount: 1}),
    p => p.ownedFont.cssWidth = 17,
    p => p.workerLocal.entries.at(-1).loaded = true,
  ]) {
    const rows = records();
    mutate(rows.fonts_empty.extra.fonts);
    assert.equal(status(rows), 'failed');
  }
});

test('partial native evidence cannot establish positive coverage', () => {
  for (const mutate of [
    p => p.workerLocal.supported = false,
    p => p.localFonts.records = [],
    p => p.ownedFont.loaded = false,
    p => p.cssNodes = [],
    p => p.windowLocal.entries = [available('Arial')],
  ]) {
    const rows = records();
    mutate(rows.all_native.extra.fonts);
    assert.equal(status(rows), 'not_tested');
  }
});

test('variable-font CSS aliases require exact native identity, not a prefix',()=>{
  const record={family:'Noto Sans JP',fullName:'Noto Sans JP Thin',postscriptName:'NotoSansJP'};
  const glyph={familyName:'Noto Sans JP Thin',postScriptName:'NotoSansJP',glyphCount:13,isCustomFont:false,fontTableHash:'a'.repeat(64),fontTableHashAlgorithm:'chromix-font-tables-v1-sha256'};
  assert.equal(nativeFontGlyphMatches('Noto Sans JP',glyph,[record]),true);
  for(const mutation of [{familyName:'Noto Sans JP Fake'},{postScriptName:'ArialMT'},{fontTableHash:null},{isCustomFont:true}])assert.equal(nativeFontGlyphMatches('Noto Sans JP',{...glyph,...mutation},[record]),false);
});
