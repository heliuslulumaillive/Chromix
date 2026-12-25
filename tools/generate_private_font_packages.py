"""Generate the Windows 159 signed loader and the historical package headers."""
import base64,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def render(controlled=True):
 manifest=ROOT/'build/private-font-packages.json';data=json.loads(manifest.read_text('utf-8'));rows=[]
 for font,items in [(True,data['fonts']),(False,data['licenses'])]:
  for item in items:
   if not re.fullmatch(r'[A-Za-z0-9_.-]+',item['file']) or not re.fullmatch(r'[a-f0-9]{64}',item['sha256']):raise ValueError('Unsafe font manifest entry')
   rows.append((item['file'],item['sha256'],item['size'],font))
 rows.append(('private-font-packages.json',hashlib.sha256(manifest.read_bytes()).hexdigest(),manifest.stat().st_size,False))
 entries='inline constexpr Asset kAssets[] = {\n'+''.join('  {L'+json.dumps(name)+','+json.dumps(sha)+','+str(size)+'ULL,'+str(font).lower()+'},\n' for name,sha,size,font in rows)+'};'
 return _header((ROOT/'tools/private_font_packages_win.h.in').read_text('utf-8').replace('// PINNED_ASSETS',entries),controlled)


def render_159():
    """Use the shared asset verifier and signed v3 view, without legacy entry points."""
    template = (ROOT / 'tools/private_font_packages_win.h.in').read_text('utf-8')
    markers = ('// PINNED_ASSETS\n', 'inline HRESULT Verify(const std::wstring &supplied,',
               '// SIGNED_CATALOG_LOADER\n', 'inline HRESULT CreateCollection(',
               '} // namespace base::uxr_private_fonts_v1')
    if any(template.count(marker) != 1 for marker in markers):
        raise ValueError('Unexpected private font template boundaries')
    assets, verify, loader, collection, end = (template.index(marker) for marker in markers)
    if not assets < verify < loader < collection < end:
        raise ValueError('Reordered private font template sections')
    controlled = (template[:assets] + template[assets + len(markers[0]):verify]
                  + template[loader:collection] + template[end:])
    return _header(controlled, True)


def _header(template, controlled):
 key=json.loads((ROOT/'build/font-catalog-key.json').read_text('utf-8'))
 public=base64.b64decode(key['cngPublicBlob'],validate=True)
 if key['schemaVersion']!=2 or key['algorithm']!='ECDSA-P256-SHA256-P1363' or len(public)!=72 or hashlib.sha256(public).hexdigest()!=key['keyId']:raise ValueError('Invalid catalog trust anchor')
 anchor='inline constexpr unsigned char kCatalogPublicKey[] = {'+','.join(str(b) for b in public)+'};'
 if controlled:
  if key.get('domain')!='ShardXFontCatalog-v3':raise ValueError('Controlled catalog requires its own signature domain')
  decoder=(ROOT/'tools/signed_font_catalog_v3_win.h.in').read_text('utf-8').replace('// TRUSTED_CATALOG_PUBLIC_KEY',anchor)
  loader=(ROOT/'tools/catalog_native_view_win.h.in').read_text('utf-8').replace('// SIGNED_CATALOG_V3',decoder)
 else:
  loader=(ROOT/'tools/signed_font_catalog_win.h.in').read_text('utf-8').replace('// TRUSTED_CATALOG_PUBLIC_KEY',anchor)
 return template.replace('// FONT_INDEX_FORMAT',(ROOT/'tools/font_face_index_win.h').read_text('utf-8')).replace('// SIGNED_CATALOG_LOADER',loader)


def check_159():
    if __package__:
        from .generate_windows_font_packages import source_from_patch
    else:
        from generate_windows_font_packages import source_from_patch
    name = 'base/uxr_private_font_packages_win.h'
    manifest = json.loads((ROOT / 'build/lite-windows159.json').read_bytes())
    patch, = (row for row in manifest['patches'] if name in row['files'])
    identity, = (row for row in manifest['source_files'] if row['path'] == name)
    raw = (ROOT / patch['path']).read_bytes()
    expected = render_159()
    if (hashlib.sha256(raw).hexdigest() != patch['sha256']
            or hashlib.sha256(expected.encode()).hexdigest() != identity['after_sha256']
            or source_from_patch(raw.decode('utf-8'), name) != expected):
        raise ValueError('Windows 159 font loader differs from the signed catalog template or recipe')


if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser()
 mode=p.add_mutually_exclusive_group()
 mode.add_argument('--write',action='store_true')
 mode.add_argument('--check',action='store_true')
 mode.add_argument('--check-159',action='store_true')
 a=p.parse_args()
 if a.check_159:
  check_159()
 elif a.write or a.check:
  from generate_windows_font_packages import source_from_patch,replace_created
  file=ROOT/'patches/lite-windows157/13-fonts.patch';patch=file.read_text('utf-8');name='base/uxr_private_font_packages_win.h';expected=render()
  if a.check:
   if source_from_patch(patch,name)!=expected:raise SystemExit('Private font source differs from frozen asset pins')
  else:file.write_text(replace_created(patch,name,expected),encoding='utf-8',newline='\n')
 else:print(render(),end='')
