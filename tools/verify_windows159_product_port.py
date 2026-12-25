"""Verify the complete ungoogled Windows 159 source port without compiling it.

This source-only lane does not modify the production recipe, checkpoint admission,
capability receipts, DLL allowlists or installed runtime.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

try:
    from . import lite_originals
    from . import restored_source_resources, verify_google_services_source as services
    from .google_services_inputs import owned, plain, write_if_changed
    from .platform_pins import load_pins
    from .verify_browser_feature_port import verify_signin
    from .verify_browser_services159 import relocated, verify as verify_services, service_requirements, verify_popup, verify_full_feature_links
    from .verify_history_retention_source import verify as verify_history
    from .verify_native_browser_source import body, compact, read, require, verify_shell
    from .verify_native_cookie_source import verify_implementation as verify_cookie
    from .verify_native_environment_controls_source import verify as verify_controls
    from .verify_translation_init_source import verify as verify_translation
except ImportError:
    import lite_originals
    import restored_source_resources
    import verify_google_services_source as services
    from google_services_inputs import owned, plain, write_if_changed
    from platform_pins import load_pins
    from verify_browser_feature_port import verify_signin
    from verify_browser_services159 import relocated, verify as verify_services, service_requirements, verify_popup, verify_full_feature_links
    from verify_history_retention_source import verify as verify_history
    from verify_native_browser_source import body, compact, read, require, verify_shell
    from verify_native_cookie_source import verify_implementation as verify_cookie
    from verify_native_environment_controls_source import verify as verify_controls
    from verify_translation_init_source import verify as verify_translation

MANIFEST = 'build/windows159-product-port.json'
RELEASE = 'build/lite-windows158.json'
FEATURES = 'build/windows158-product-port.json'
PATCH_FLAGS = ['-p1', '--batch', '--fuzz=0', '--binary', '--get=0',
               '--no-backup-if-mismatch', '--reject-file=-']
HEX = re.compile(r'[0-9a-f]{64}\Z')
ADDITIONS = {
    '24': {'chrome/browser/ungoogled_flag_entries.h', 'chrome/browser/ungoogled_flag_choices.h',
           'chrome/browser/ui/webui/ungoogled_first_run.h'},
}
SIGNIN_CLIENT = 'chrome/browser/signin/chrome_signin_client.cc'
NATIVE_SERVICES = {
    'chrome/browser/new_tab_page/one_google_bar/one_google_bar_loader_impl.cc',
    'chrome/browser/resources/settings/autofill_page/payments/payments_page.html.ts',
    'chrome/browser/resources/settings/autofill_page/payments/payments_page.ts',
    'chrome/browser/search/search.cc',
    'chrome/browser/ui/views/app_menu/action_app_menu_manager.cc',
    'components/autofill/core/browser/data_manager/addresses/address_data_manager.cc',
    'components/autofill/core/common/autofill_prefs.cc',
    'components/payments/core/payment_prefs.cc',
    'components/themes/ntp_background_service.cc',
}
RETIRED_IMPLEMENTATION_SYMBOLS = {
    'third_party/blink/renderer/platform/fonts/font_cache.cc': {'UxrSurfaceMode', 'uxr-fonts-experimental-packages', 'uxr_surface_reference_data', 'uxr_surface_v1'},
    'third_party/blink/renderer/core/dom/element.cc': {'UxrLegacyRects'},
    'third_party/blink/renderer/core/dom/range.cc': {'UxrLegacyRects'},
}
RETIRED_HELPERS = {
    'components/ungoogled/farble_seed.cc', 'components/ungoogled/farble_seed.h',
    'components/ungoogled/fingerprint_data.h',
    'third_party/blink/renderer/modules/webgl/gpu_info.cc',
    'third_party/blink/renderer/modules/webgl/gpu_info.h',
}
INCLUDE_ONLY = {'third_party/blink/renderer/' + n for n in (
    'modules/credentialmanagement/public_key_credential.cc', 'core/layout/layout_theme_font_provider_default.cc',
    'platform/fonts/skia/skia_text_metrics.cc', 'core/frame/screen.cc',
    'modules/screen_details/screen_detailed.cc', 'modules/screen_orientation/screen_orientation.cc',
    'core/frame/local_dom_window.cc', 'modules/plugins/dom_plugin_array.cc')}


def digest(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


def source(tree: Path, name: str, binaries=()) -> bytes | None:
    path = owned(tree, name)
    if path.exists() and not path.is_file():
        raise ValueError('Expected a regular source file: ' + name)
    raw = path.read_bytes() if path.is_file() else None
    return raw.replace(b'\r\n', b'\n') if raw is not None and name not in binaries else raw


def load(repo: Path) -> dict:
    manifest = json.loads(owned(repo, MANIFEST).read_bytes())
    payload = {k: v for k, v in manifest.items() if k != 'manifestSha256'}
    if (manifest.get('schemaVersion') != 1 or manifest.get('kind') != 'ungoogled-windows159-source-port'
            or manifest.get('manifestSha256') != digest(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode())
            or manifest.get('chromiumVersion') != '159.0.8154.112'
            or any(manifest.get(k) is not False for k in ('compiled', 'runtimeAccepted', 'installed'))):
        raise ValueError('Invalid source-only 159 manifest')
    pins = load_pins(repo, 'windows')
    for key, pin in [('chromiumVersion', 'ChromiumVersion'), ('coreCommit', 'UngoogledCommit'),
                     ('windowsCommit', 'UngoogledWindowsCommit')]:
        if manifest[key] != pins[pin]:
            raise ValueError('159 source manifest differs from the platform pins: ' + key)
    for name, field in [(RELEASE, 'releaseManifestSha256'), (FEATURES, 'parentPortManifestSha256')]:
        if digest(owned(repo, name).read_bytes()) != manifest[field]:
            raise ValueError('Changed source lineage: ' + name)
    release = json.loads(owned(repo, RELEASE).read_bytes())
    features = json.loads(owned(repo, FEATURES).read_bytes())
    if (manifest['releaseSource'] != '3716652de7c651cea1309a62ea646145d20471f8'
            or manifest['releaseManifestSha256'] != 'bebf80eaafaa56bb1664ac02a680ef8107568423cc04461f4e12dd561ef3c19f'
            or release['source_port_manifest_sha256'] != manifest['parentPortManifestSha256']
            or release['patches'][:-1] != [{k: g[k] for k in ('path','sha256','files')} for g in features['groups']]):
        raise ValueError('Wrong release ancestor')
    if manifest['restore_pruned_resources'] != {relocated(n): v for n, v in release['runtime']['restore_pruned_resources'].items()}:
        raise ValueError('Changed native resource contract')
    originals = {row['path']: row for row in release['patches'][:-1]}
    for name, row in originals.items():
        if digest(owned(repo, name).read_bytes()) != row['sha256']:
            raise ValueError('Changed 158 release input: ' + name)
    groups = manifest['groups']
    if len(groups) != 26 or {g['releasePatch'] for g in groups} != set(originals):
        raise ValueError('The port must cover all 26 original product topics')
    targets, patch_paths = set(), set()
    for group in groups:
        original = originals[group['releasePatch']]
        additions = ADDITIONS.get(Path(group['releasePatch']).name[:2], set())
        raw = owned(repo, group['path']).read_bytes()
        actual = [n.decode() for n in re.findall(rb'^diff --git a/(\S+) b/\S+$', raw, re.M)]
        if (group['releaseSha256'] != original['sha256'] or digest(raw) != group['sha256']
                or actual != group['files'] or not actual or len(actual) != len(set(actual))
                or not additions.issubset(actual) or targets.intersection(actual)
                or not (set(actual) - additions).issubset(map(relocated, original['files']))
                or group['path'] in patch_paths):
            raise ValueError('Invalid or overlapping product group: ' + group['path'])
        targets.update(actual)
        patch_paths.add(group['path'])
    generated = {p.relative_to(repo).as_posix() for p in owned(repo, 'patches/lite-windows159-complete').glob('*.patch')}
    if generated != {n for n in patch_paths if n.startswith('patches/lite-windows159-complete/')}:
        raise ValueError('Unexpected complete-port patch inventory')
    rows = manifest['sourceFiles']
    names = [r['path'] for r in rows]
    expected = {relocated(r['path']) for r in features['sourceFiles']}
    extras = set().union(*ADDITIONS.values())
    expected.update(extras | {SIGNIN_CLIENT} | NATIVE_SERVICES)
    if len(names) != len(set(names)) or set(names) != expected:
        raise ValueError('The complete port has missing or duplicate source paths')
    for row in rows:
        owned(repo, row['path'])
        if any(row[k] is not None and not HEX.fullmatch(row[k]) for k in ('before', 'after')):
            raise ValueError('Invalid source identity: ' + row['path'])
    changed = {r['path'] for r in rows if r['before'] != r['after']}
    restored = set(lite_originals.originals(manifest))
    if (not NATIVE_SERVICES.issubset(restored) or not restored.issubset(changed) or restored.intersection(manifest['restore_pruned_resources'])
            or targets != changed - restored - set(manifest['restore_pruned_resources'])):
        raise ValueError('Patches do not cover the declared source changes')
    row_map = {r['path']: r for r in rows}
    if any(row_map[n]['before'] is not None or row_map[n]['after'] is not None for n in RETIRED_HELPERS):
        raise ValueError('Retired helper files must remain absent')
    # Pin complete pre/postimages where old include or helper symbols were retired.
    scoped = sorted((n, row_map[n]['before'], row_map[n]['after']) for n in INCLUDE_ONLY | extras | RETIRED_IMPLEMENTATION_SYMBOLS.keys())
    if digest(json.dumps(scoped, separators=(',', ':')).encode()) != (
            'e53fe12dffb76cd9a545f0bc22e4d61e449d8143c1c52302eeafc28495fdae29'):
        raise ValueError('Unreviewed include, helper or retired flag change')
    manual = manifest['manualResolutions']
    expected_manual = {
        'chrome/browser/download/BUILD.gn',
        'chrome/browser/enterprise/connectors/analysis/content_analysis_delegate.cc',
        'chrome/browser/enterprise/signals/profile_signals_collector.cc',
        'chrome/browser/feedback/BUILD.gn',
        'chrome/browser/glic/host/glic_web_client_handler.cc',
        'chrome/browser/permissions/prediction_service/contextual_notification_permission_ui_selector.cc',
        'chrome/browser/policy/browser_signin_policy_handler.cc',
        'chrome/browser/resources/settings/privacy_page/personalization_options.html.ts',
        'chrome/browser/resources/settings/privacy_page/security/security_page.html.ts',
        'chrome/browser/resources/settings/site_settings/v8_page.ts',
        'chrome/browser/safe_browsing/BUILD.gn',
        'chrome/browser/safe_browsing/advanced_protection/advanced_protection_status_manager_desktop.cc',
        'chrome/browser/safe_browsing/advanced_protection/advanced_protection_status_manager_unittest.cc',
        'chrome/browser/safe_browsing/interstitials/chrome_safe_browsing_blocking_page_factory.cc',
        'chrome/browser/safe_browsing/interstitials/safe_browsing_blocking_page_test.cc',
        'chrome/browser/safe_browsing/password_protection/chrome_password_protection_service.cc',
        'chrome/browser/safe_browsing/password_protection/chrome_password_protection_service.h',
        'chrome/browser/safe_browsing/password_protection/chrome_password_protection_service_browsertest.cc',
        'chrome/browser/safe_browsing/password_protection/chrome_password_protection_service_sync_browsertest.cc',
        'chrome/browser/safe_browsing/realtime/url_lookup_service_factory.cc',
        'chrome/browser/safe_browsing/settings/generated_safe_browsing_pref.cc',
        'chrome/browser/safe_browsing/settings/generated_safe_browsing_pref.h',
        'chrome/browser/signin/dice_tab_helper.h',
        'chrome/browser/signin/process_dice_header_delegate_impl_unittest.cc',
        'chrome/browser/site_protection/site_familiarity_utils.cc',
        'chrome/browser/ui/tab_contents/BUILD.gn',
        'chrome/browser/ui/toasts/toast_service.cc',
        'chrome/browser/ui/toolbar/app_menu_model.cc',
        'chrome/browser/ui/views/file_system_access/BUILD.gn',
        'chrome/browser/ui/views/profiles/profile_picker_sign_in_provider.cc',
        'chrome/browser/ui/views/profiles/profile_picker_sign_in_provider_browsertest.cc',
        'chrome/browser/ui/views/safe_browsing/password_protection/password_reuse_modal_warning_dialog.h',
        'chrome/browser/ui/views/toolbar/app_menu.cc',
        'chrome/browser/ui/webui/settings/settings_ui.cc',
        'chrome/browser/ui/webui/signin/history_sync_optin_helper_browsertest.cc',
        'chrome/browser/ui/webui/signin/inline_login_handler.cc',
        'chrome/browser/ui/webui/signin/signin_utils_desktop.cc',
        'chrome/browser/webshare/BUILD.gn',
        'chrome/renderer/chrome_content_renderer_client.cc',
        'chrome/test/BUILD.gn',
        'components/commerce/core/shopping_service.cc',
        'components/gcm_driver/gcm_client_impl.cc',
        'components/gcm_driver/gcm_driver_desktop.cc',
        'components/history/core/browser/expire_history_backend.cc',
        'components/safe_browsing/content/browser/interstitials/base_blocking_page.cc',
        'components/safe_browsing/content/browser/interstitials/ui_manager.cc',
        'components/safe_browsing/content/browser/interstitials/ui_manager_unittest.cc',
        'components/safe_browsing/content/browser/navigation_observer/safe_browsing_navigation_observer_manager.cc',
        'components/safe_browsing/content/resources/download_file_types/empty_file_type_policy.pb',
        'components/safe_browsing/core/browser/BUILD.gn',
        'components/safe_browsing/core/browser/db/sb_protocol_manager_util.h',
        'components/safe_browsing/core/browser/hashprefix_realtime/ohttp_key_service.cc',
        'components/safe_browsing/core/browser/metrics_collector/safe_browsing_metrics_collector.cc',
        'components/safe_browsing/core/browser/ping_manager/ping_manager.cc',
        'components/safe_browsing/core/common/hashprefix_realtime/hash_realtime_utils.cc',
        'components/send_tab_to_self/entry_point_display_reason.cc',
        'components/signin/internal/identity_manager/primary_account_manager.cc',
        'components/sync/service/sync_prefs.cc',
        'extensions/browser/extension_allowlist.cc',
        'third_party/blink/renderer/core/frame/web_frame_widget_impl.cc',
        'third_party/blink/renderer/core/frame/web_frame_widget_impl.h',
        'third_party/blink/renderer/core/frame/web_frame_widget_test.cc',
        'third_party/blink/renderer/core/frame/web_remote_frame_impl.cc',
        'third_party/blink/renderer/core/html/canvas/canvas_async_blob_creator.cc',
        'third_party/blink/renderer/core/html/canvas/text_metrics.cc',
        'third_party/blink/renderer/core/html/canvas/text_metrics.h',
        'third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc',
        'third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.h',
        'third_party/blink/renderer/modules/media_capabilities/media_capabilities.cc',
        'third_party/blink/renderer/modules/mediarecorder/media_recorder.cc',
        'third_party/blink/renderer/modules/mediarecorder/media_recorder_handler.cc',
        'third_party/blink/renderer/modules/webaudio/audio_context.cc',
        'third_party/blink/renderer/modules/webaudio/realtime_audio_destination_handler.cc',
        'third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc',
        'third_party/blink/renderer/platform/graphics/image_data_buffer.cc',
        'third_party/blink/renderer/platform/graphics/image_data_buffer.h',
        'third_party/blink/renderer/platform/widget/widget_base.cc',
    }
    if set(manual) != expected_manual or any(manual[n] != {k: row_map[n][k] for k in ('before', 'after')} for n in manual):
        raise ValueError('Manual resolution identities differ from the source inventory')
    return manifest


def verify_rendering_adaptations(src: Path) -> list[str]:
    inspector = 'third_party/blink/renderer/core/inspector/inspector_css_agent.cc'
    require(read(src, inspector), ['Digestor digest(HashAlgorithm::kSha256);'], inspector)
    canvas = 'third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d'
    header = read(src, canvas + '.h')
    require(header, ['void ResetInternal() override;', 'UxrCanvasInputs() const override;'], canvas + '.h')
    if 'voidReset()override;' in compact(header):
        raise ValueError('Canvas still declares the removed 157 Reset override')
    reset = compact(body(read(src, canvas + '.cc'), 'BaseRenderingContext2D::ResetInternal'))
    if not reset.startswith('uxr_canvas_inputs_.reset();Canvas2DRecorderContext::ResetInternal();'):
        raise ValueError('Canvas reset must clear the input mask before the 158 recorder reset')
    audio = 'third_party/blink/renderer/modules/webaudio/offline_audio_context.cc'
    text = compact(body(read(src, audio), 'OfflineAudioContext::OnChunkRendered'))
    start = text.index('CHECK(rendered_buffer);')
    text = text[start:]
    steps = ['rendered_buffer->FinalizeUxrRenderedSamples();', 'resolver->Resolve(rendered_buffer.Get());',
             'if(IsContextCleared()||ContextState()==V8AudioContextState::Enum::kClosed)',
             'CHECK_EQ(pending_render_targets_.front(),rendered_buffer);', 'pending_render_targets_.TakeFirst();']
    offsets = [text.index(step) for step in steps]
    if offsets != sorted(offsets) or len(offsets) != len(set(offsets)):
        raise ValueError('Offline audio finalization or reentrant render-queue ordering changed')
    handler = 'third_party/blink/renderer/modules/webaudio/audio_handler.cc'
    require(read(src, handler), ['#include <cmath>'], handler)
    webgl = 'third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc'
    require(read(src, webgl), [
        '#include "third_party/blink/renderer/platform/scheduler/public/thread_scheduler.h"',
        '#include "third_party/blink/renderer/platform/weborigin/security_origin.h"'], webgl)
    return [inspector, canvas + '.h', canvas + '.cc', audio, handler, webgl]


def verify_release_custom_symbols(src: Path, repo: Path) -> list[str]:
    release = json.loads(owned(repo, RELEASE).read_bytes())
    symbol = re.compile(r'\b(?:Uxr\w+|UXR_\w+|uxr[-_][\w-]+|shardx[-_][\w-]+)')
    checked = []
    for group in release['patches'][:-1]:
        raw = owned(repo, group['path']).read_text('utf-8')
        for section in re.split(r'(?m)(?=^diff --git )', raw):
            if not section:
                continue
            name = relocated(section.splitlines()[0].split()[3][2:])
            if not name.endswith(('.cc', '.h', '.mm', '.cpp', '.cxx')):
                continue
            additions = '\n'.join(line[1:] for line in section.splitlines() if line.startswith('+') and not line.startswith('+++'))
            required = set(symbol.findall(additions))
            if not required:
                continue
            if name in RETIRED_HELPERS:
                if owned(src, name).exists():
                    raise ValueError('Unexpected retired source: ' + name)
                continue
            if name in INCLUDE_ONLY:
                required.discard('uxr_config')
            retired = RETIRED_IMPLEMENTATION_SYMBOLS.get(name, set())
            required.difference_update(retired)
            actual = set(symbol.findall(read(src, name)))
            if retired & actual:
                raise ValueError('Obsolete helpers reintroduced: ' + name)
            if required - actual:
                raise ValueError('Full release custom symbols were lost in ' + name + ': ' + ', '.join(sorted(required - actual)))
            checked.append(name)
    return checked


def verify_slim_changes(src: Path) -> list[str]:
    """Protect the common cases as well as the optional and legacy paths."""
    blink = 'third_party/blink/renderer/'
    popup = ('chrome/browser/ui/views/safe_browsing/password_protection/'
             'password_reuse_modal_warning_dialog.cc')
    checks = {
        SIGNIN_CLIENT: ['prefs->SetBoolean(prefs::kSigninAllowed, false);',
                        'prefs->SetString(prefs::kGaiaCookieLastListAccountsBinaryData, "");',
                        'prefs->SetString(prefs::kGoogleServicesAccountId, "");',
                        'prefs->SetBoolean(prefs::kGoogleServicesConsentedToSync, false);',
                        'prefs->SetString(prefs::kGoogleServicesSigninScopedDeviceId, "");',
                        'prefs->SetList(prefs::kAccountInfo, base::ListValue());'],
        popup: ['service_->AddObserver(this);', 'service_->RemoveObserver(this);',
                'CreateSavedPasswordReuseModalWarningDialog(message_body);',
                'CreateGaiaPasswordReuseModalWarningDialog(message_body_label);'],
        'components/autofill/core/common/autofill_prefs.cc':
            ['kAutofillProfileEnabled, true,', 'kAutofillCreditCardEnabled, true,'],
        'components/payments/core/payment_prefs.cc': ['kCanMakePaymentEnabled, true,'],
        'chrome/browser/ui/views/app_menu/action_app_menu_manager.cc':
            ['chip_text = GetSigninStatusChipString(profile);'],
        'chrome/browser/new_tab_page/one_google_bar/one_google_bar_loader_impl.cc':
            ['callbacks_.push_back(std::move(callback));'],
        'components/autofill/core/browser/data_manager/addresses/address_data_manager.cc':
            ['sync_service_->GetActiveDataTypes().Has(syncer::CONTACT_INFO)'],
        'chrome/app/chrome_main.cc': ['{"fingerprint-storage-quota", "uxr-storage-quota"}',
                                    '"fingerprint-hdr", "uxr-hdr", "uxr-voices",',
                                    'set_switch("uxr-voices-mode-sapi",',
                                    'set_switch("uxr-voices-mode-locale",'],
        'storage/browser/quota/quota_manager_impl.cc': [
            'GetSwitchValueASCII("uxr-storage-quota")',
            'if (const auto quota = FingerprintStorageQuotaBytes()) return *quota;',
            'return settings.per_storage_key_quota;', 'return FingerprintStorageQuotaBytes();'],
        'base/uxr_config.cc': ['UxrSurfacePolicy UxrConfig::RectPolicy() const',
                              'surface_modes_.noise_disabled || surface_modes_.raw'],
        blink + 'platform/fonts/font_cache.cc': [
            'if (!config.IsInitialized()) return true;',
            'static const bool needs_filter = '
            'config.Has("uxr-fonts-allowlist") || config.Has("uxr-fonts-local-allowlist");'],
        blink + 'modules/font_access/font_access.cc': [
            'if (filter_families && !FontCache::IsUxrLocalFontFamilyAllowed('],
        'chrome/browser/prefs/browser_prefs.cc': [
            'profile_prefs->ClearPref(kBundledSettingsCheckedMigrateUserToEnhancedBundle);'],
    }
    for name, tokens in checks.items():
        text = read(src, name)
        require(body(text, 'ClearPrefsForOtrProfile') if name == SIGNIN_CLIENT else text, tokens, name)
    # Only the explicit public/internal alias pair may mention the quota in startup.
    if read(src, 'chrome/app/chrome_main.cc').count('storage-quota') != 2:
        raise ValueError('Storage quota must be opt-in, including for seeded launches')
    for name in RETIRED_HELPERS:
        if owned(src, name).exists():
            raise ValueError('Retired source still present: ' + name)
    for name in ('components/ungoogled/BUILD.gn', blink + 'modules/webgl/BUILD.gn',
                 blink + 'modules/webgl/webgl_rendering_context_base.cc'):
        if any(Path(f).name in read(src, name) for f in RETIRED_HELPERS):
            raise ValueError('Stale helper dependency: ' + name)
    for suffix in ('element.cc', 'range.cc'):
        name = blink + 'core/dom/' + suffix
        text = read(src, name)
        if ('SurfaceModes()' in text or text.count('ApplyUxrRectSize(rect, policy)') != 2
                or text.count('.IsLegacy()') != 2):
            raise ValueError('Rectangle policy or legacy semantics changed: ' + name)
    startup = read(src, 'chrome/app/chrome_main.cc')
    for name in ('uxr-hdr', 'fingerprint-hdr', 'uxr-voices'):
        if startup.count('"' + name + '"') != 1:
            raise ValueError('Retired startup argument still active: ' + name)
    for name in ADDITIONS['24']:
        if re.search(r'keep-old-history|extension-mime-request-handling|kExtensionHandlingChoices', read(src, name)):
            raise ValueError('Retired flag or stale first-run instruction: ' + name)
    for ext in ('cc', 'h'):
        if 'kBundledSettingsCheckedMigrateUserToEnhancedBundle' in read(
                src, 'components/safe_browsing/core/common/safe_browsing_prefs.' + ext):
            raise ValueError('Obsolete preference must be migration-only')
    return sorted(checks)


def verify_source_checks(src: Path, repo: Path | None = None) -> dict:
    repo = repo or Path(__file__).resolve().parents[1]
    requirements = service_requirements()
    for name in ('base/BUILD.gn', 'base/uxr_surface_modes_test_main.cc', 'content/browser/speech/tts_win.cc'):
        requirements[name] = services.REQUIRED[name]
    return {
        **verify_services(src, complete=True),
        'completeServiceAndRetirementGates': services.verify_requirements(src, requirements, require_security=True, require_lite_retirement=True, web_package_159=True),
        'nativeEnvironmentControls': verify_controls(src),
        'cookieImplementation': verify_cookie(src),
        'historyRetention': verify_history(src),
        'translation': verify_translation(src),
        'windowsShellAndAvatar': verify_shell(src, account_overlay=True),
        'signinAndHistorySync': verify_signin(src),
        'rendering158Adaptations': verify_rendering_adaptations(src),
        'releaseCustomSymbolCoverage': verify_release_custom_symbols(src, repo),
        'slim159': verify_slim_changes(src),
    }


def verify_negative_controls(src: Path) -> list[str]:
    prefix = 'third_party/blink/renderer/modules/'
    cases = [
        ('slim-otr-pref', SIGNIN_CLIENT, 'prefs->SetBoolean(prefs::kSigninAllowed, false);', ''),
        ('slim-password-warning', 'chrome/browser/ui/views/safe_browsing/password_protection/password_reuse_modal_warning_dialog.cc',
         'service_->AddObserver(this);', ''),
        ('slim-menu-status', 'chrome/browser/ui/views/app_menu/action_app_menu_manager.cc',
         'chip_text = GetSigninStatusChipString(profile);', ''),
        ('slim-payment-default', 'components/payments/core/payment_prefs.cc',
         'kCanMakePaymentEnabled, true,', 'kCanMakePaymentEnabled, false,'),
        ('slim-voice-routing', 'chrome/app/chrome_main.cc',
         'set_switch("uxr-voices-mode-sapi",', 'set_switch("uxr-voices",'),
        ('slim-form-default', 'components/autofill/core/common/autofill_prefs.cc',
         'kAutofillProfileEnabled, true,', 'kAutofillProfileEnabled, false,'),
        ('slim-card-default', 'components/autofill/core/common/autofill_prefs.cc',
         'kAutofillCreditCardEnabled, true,', 'kAutofillCreditCardEnabled, false,'),
        ('slim-implicit-quota', 'chrome/app/chrome_main.cc',
         'append_default("uxr-hw-concurrency", "8");', 'append_default("uxr-storage-quota", "102400");'),
        ('slim-explicit-quota', 'chrome/app/chrome_main.cc',
         '"fingerprint-storage-quota"', '"retired-argument"'),
        ('slim-font-list', 'third_party/blink/renderer/platform/fonts/font_cache.cc',
         'config.Has("uxr-fonts-local-allowlist");', 'false;'),
        ('slim-legacy-rects', 'third_party/blink/renderer/core/dom/range.cc',
         'policy.IsLegacy()', 'false'),
        ('obsolete-font-digest-enum', 'third_party/blink/renderer/core/inspector/inspector_css_agent.cc',
         'Digestor digest(HashAlgorithm::kSha256);', 'Digestor digest(kHashAlgorithmSha256);'),
        ('popup-sizing-signature', 'third_party/blink/renderer/core/frame/web_frame_widget_impl.cc',
         'bool WebFrameWidgetImpl::ApplyVisualPropertiesSizing(',
         'void WebFrameWidgetImpl::ApplyVisualPropertiesSizing('),
        ('gpu-startup-preflight-removed', 'chrome/browser/chrome_browser_main.cc',
         'if (!UxrPrepareRequiredGpu())', 'if (false)'),
        ('inherited-screen-connection-removed', 'third_party/blink/renderer/core/frame/web_frame_widget_impl.cc',
         'inherited_emulated_screen_infos_ = visual_properties.emulated_screen_infos;',
         'inherited_emulated_screen_infos_.reset();'),
        ('canvas-old-reset', prefix + 'canvas/canvas2d/base_rendering_context_2d.h',
         'void ResetInternal() override;', 'void ResetInternal() override;\n  void Reset() override;'),
        ('canvas-input-mask-not-reset', prefix + 'canvas/canvas2d/base_rendering_context_2d.cc',
         '  uxr_canvas_inputs_.reset();', '  // Input mask reset deliberately removed for the negative control.'),
        ('audio-output-not-finalized', prefix + 'webaudio/offline_audio_context.cc',
         '  rendered_buffer->FinalizeUxrRenderedSamples();', ''),
        ('audio-queue-popped-before-resolve', prefix + 'webaudio/offline_audio_context.cc',
         '  resolver->Resolve(rendered_buffer.Get());',
         '  pending_render_targets_.TakeFirst();\n  resolver->Resolve(rendered_buffer.Get());'),
        ('audio-reentrant-close-unchecked', prefix + 'webaudio/offline_audio_context.cc',
         'if (IsContextCleared() ||\n      ContextState() == V8AudioContextState::Enum::kClosed) {\n    // close() or teardown',
         'if (false) {\n    // close() or teardown'),
        ('audio-math-header-missing', prefix + 'webaudio/audio_handler.cc', '#include <cmath>', ''),
        ('webgl-scheduler-header-missing', prefix + 'webgl/webgl_rendering_context_base.cc',
         '#include "third_party/blink/renderer/platform/scheduler/public/thread_scheduler.h"', ''),
        ('webgl-origin-header-missing', prefix + 'webgl/webgl_rendering_context_base.cc',
         '#include "third_party/blink/renderer/platform/weborigin/security_origin.h"', ''),
    ]
    rejected = []
    for label, name, old, new in cases:
        path = owned(src, name)
        raw = path.read_bytes()
        text = raw.decode('utf-8')
        if old not in text:
            raise ValueError('Negative control has no source target: ' + label)
        try:
            write_if_changed(path, text.replace(old, new, 1).encode())
            try:
                if label.startswith('slim-'):
                    verify_slim_changes(src)
                elif label == 'popup-sizing-signature':
                    verify_popup(src, complete=True)
                elif label in ('gpu-startup-preflight-removed', 'inherited-screen-connection-removed'):
                    verify_full_feature_links(src)
                else:
                    verify_rendering_adaptations(src)
            except ValueError:
                rejected.append(label)
            else:
                raise AssertionError('Invalid rendering source was accepted: ' + label)
        finally:
            write_if_changed(path, raw)
    return rejected


def verify_gn(src: Path, manifest: dict, gn_bin: Path) -> dict:
    version = subprocess.check_output([str(gn_bin), '--version'], text=True).strip()
    if '4df39f484f1f' not in version:
        raise ValueError('Expected the pinned Windows 159 GN parser')
    checked = {}
    for row in manifest['sourceFiles']:
        name = row['path']
        if name.endswith(('.gn', '.gni')) and row['after'] is not None:
            raw = source(src, name)
            if digest(raw) != row['after']:
                raise ValueError('GN parser source identity mismatch: ' + name)
            subprocess.run([str(gn_bin), 'format', '--stdin'], input=raw,
                           stdout=subprocess.DEVNULL, check=True)
            checked[name] = row['after']
    return {'method': 'GN parse only; no generation, compilation or linking', 'toolVersion': version,
            'toolSha256': digest(gn_bin.read_bytes()), 'files': checked, 'passed': len(checked)}


def verify(repo: Path, baseline: Path, patch_bin: Path, *, chromium: Path, export_source: Path | None = None,
           gn_bin: Path | None = None) -> dict:
    manifest = load(repo)
    binaries = manifest['restore_pruned_resources']
    with tempfile.TemporaryDirectory(prefix='shardx-159-complete-source-') as tmp:
        tree = Path(tmp)
        for row in manifest['sourceFiles']:
            data = source(baseline, row['path'], binaries)
            if digest(data) != row['before']:
                raise ValueError('Wrong upstream source: ' + row['path'])
            if data is not None:
                write_if_changed(owned(tree, row['path']), data)
        pairs = lite_originals.originals(manifest)
        lite_originals.restore(tree, chromium, pairs)
        patches = [owned(repo, group['path']).read_bytes() for group in manifest['groups']]
        for raw in patches:
            subprocess.run([str(patch_bin), *PATCH_FLAGS, '--forward'], input=raw, cwd=tree,
                           check=True, stdout=subprocess.DEVNULL)
        restored_source_resources.restore(tree, repo, manifest)
        for row in manifest['sourceFiles']:
            if digest(source(tree, row['path'], binaries)) != row['after']:
                raise ValueError('Wrong ported source: ' + row['path'])
        checks = verify_source_checks(tree, repo)
        negative_controls = verify_negative_controls(tree)
        gn_syntax = verify_gn(tree, manifest, gn_bin) if gn_bin is not None else {'status': 'not-run'}
        restored_source_resources.verify(tree, repo, manifest)
        if export_source is not None:
            export_source = plain(export_source)
            export_source.mkdir(parents=True, exist_ok=False)
            for row in manifest['sourceFiles']:
                data = source(tree, row['path'], binaries)
                if data is not None:
                    write_if_changed(owned(export_source, row['path']), data)
        for raw in reversed(patches):
            subprocess.run([str(patch_bin), *PATCH_FLAGS, '--reverse'], input=raw, cwd=tree,
                           check=True, stdout=subprocess.DEVNULL)
        for name in binaries:
            owned(tree, name).unlink()
        lite_originals.restore(tree, baseline, pairs, reverse=True)
        for row in manifest['sourceFiles']:
            if digest(source(tree, row['path'], binaries)) != row['before']:
                raise ValueError('Reverse replay did not recover upstream: ' + row['path'])
    return {'status': 'complete-source-port-verified', 'chromiumVersion': manifest['chromiumVersion'],
            'coreCommit': manifest['coreCommit'], 'windowsCommit': manifest['windowsCommit'],
            'releaseSource': manifest['releaseSource'], 'manifestSha256': digest(owned(repo, MANIFEST).read_bytes()),
            'productGroups': len(patches), 'forwardAndReverseFiles': len(manifest['sourceFiles']),
            'restoredOriginals': len(pairs),
            'sourceChecks': checks, 'negativeControlsRejected': negative_controls,
            'gnSyntax': gn_syntax,
            'compiled': False, 'runtimeAccepted': False, 'installed': False}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--baseline', type=Path, required=True, help='Full ungoogled Windows 159 source after core, Windows patches and pruning')
    parser.add_argument('--chromium', type=Path, required=True, help='Pristine Chromium 159 archive files before upstream patches')
    parser.add_argument('--patch-bin', type=Path, default=Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/usr/bin/patch.exe')
    parser.add_argument('--gn-bin', type=Path, help='Optionally parse every reviewed GN/GNI file using the pinned Windows 159 GN executable')
    parser.add_argument('--export-source', type=Path, help='Export only the verified source projection to a new directory, not a full checkout')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    result = verify(args.repo.absolute(), args.baseline.absolute(), args.patch_bin.absolute(),
                    chromium=args.chromium.absolute(), export_source=args.export_source,
                    gn_bin=args.gn_bin.absolute() if args.gn_bin else None)
    report = (json.dumps(result, ensure_ascii=False, indent=2) + '\n').encode()
    if args.report:
        if args.report.exists() and args.report.read_bytes() != report:
            raise ValueError('Use a fresh report path')
        write_if_changed(args.report, report)
    print(f"Verified {result['productGroups']} product groups and {result['forwardAndReverseFiles']} source paths; no build or runtime acceptance")


if __name__ == '__main__':
    main()
