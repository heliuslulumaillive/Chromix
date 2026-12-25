#!/usr/bin/env python3
"""Cheap source checks for the sign-in/persistence regressions found in review.

This is not an account/network test. It prevents known disabled implementations
from reaching a long native compile and complements the later interactive probe.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import re

CPP_TOKENS = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|(?P<comment>//[^\r\n]*|/\*[\s\S]*?\*/)')

REQUIRED = {
    'base/BUILD.gn': ['"uxr_voice_compat.h"', '"uxr_voice_compat_tests.cc"'],
    'base/uxr_surface_modes_test_main.cc': [
        'const int voices = RunVoiceCompatibilityTests();',
        'Check(voices == 0, "Windows voice compatibility routing checks");',
    ],
    'content/browser/speech/tts_win.cc': [
        '#include "base/uxr_voice_compat.h"',
        'SetVoiceFromName(base::uxr_voice_compat::NativeVoiceName(voice));',
        'base::uxr_voice_compat::AppendWindowsCompatibilityVoices(out_voices);',
    ],
    'BUILD.gn': ['"//chrome/test:native_passkey_unittests"'],
    'chrome/test/BUILD.gn': [
        'test("native_passkey_unittests")',
        '"../browser/webauthn/authenticator_request_dialog_model_unittest.cc"',
        '"../../device/fido/win/authenticator_unittest.cc"',
        'assert_no_deps = [',
        '"//chrome/test/base:chrome_render_view_host_test_harness"',
        '"//chrome/test/base:chrome_unit_test_suite"',
        '"//chrome/test/data/webui:*"',
    ],
    'chrome/test/base/BUILD.gn': [
        '"//chrome/browser/extensions:test_extension_system"',
    ],
    'chrome/browser/extensions/BUILD.gn': [
        'source_set("test_extension_system")',
        'public_deps = [ ":test_extension_system" ]',
    ],
    'chrome/test/base/testing_browser_process.h': [
        '#if BUILDFLAG(SAFE_BROWSING_AVAILABLE)\n'
        '  safe_browsing::SafeBrowsingService* safe_browsing_service() override;\n'
        '#endif',
        '#if BUILDFLAG(SAFE_BROWSING_AVAILABLE)\n'
        '  void SetSafeBrowsingService(safe_browsing::SafeBrowsingService* sb_service);\n'
        '#endif',
        '#if BUILDFLAG(SAFE_BROWSING_AVAILABLE)\n'
        '  scoped_refptr<safe_browsing::SafeBrowsingService> sb_service_;\n'
        '#endif',
    ],
    'chrome/test/base/testing_browser_process.cc': [
        '#if BUILDFLAG(SAFE_BROWSING_AVAILABLE)\n'
        'safe_browsing::SafeBrowsingService*\n'
        'TestingBrowserProcess::safe_browsing_service()',
        '#if BUILDFLAG(SAFE_BROWSING_AVAILABLE)\n'
        'void TestingBrowserProcess::SetSafeBrowsingService(',
    ],
    'chrome/browser/webauthn/authenticator_request_dialog_controller.cc': [
        'std::get_if<Mechanism::Credential>(&model_->mechanisms[0].type)',
        'transport_availability_.has_win_native_api_authenticator && credential &&',
        'credential->value().source == AuthenticatorType::kWinNative',
    ],
    'chrome/browser/webauthn/authenticator_request_dialog_model_unittest.cc': [
        'WinSingleCachedCredentialPreservesOriginalAllowList',
        'Automatic Windows dispatch must preserve the RP allow-list',
    ],
    'device/fido/win/authenticator.cc': [
        'api->Version() >= WEBAUTHN_API_VERSION_9',
        'credentials.empty() && supports_native_passkey_providers',
        'FilterFoundCredentials(&credentials, allow_list)',
        'FidoRequestHandlerBase::RecognizedCredential::kUnknown',
    ],
    'device/fido/win/authenticator_unittest.cc': [
        'GetCredentialInformationForRequest_NativeProvidersEmptyCache',
        'GetCredentialInformationForRequest_NativeProvidersFilteredCache',
        'GetCredentialInformationForRequest_NativeProvidersPreservesMatch',
        'GetCredentialInformationForRequest_NativeProvidersRespectsTransports',
        'GetCredentialInformationForRequest_NativeProvidersUnavailableBeforeV9',
    ],
    'chrome/browser/BUILD.gn': ['"//chrome/browser/security_events"'],
    'chrome/browser/enterprise/BUILD.gn': ['"signin/managed_profile_creation_controller.cc"'],
    'chrome/browser/enterprise/signin/managed_profile_creation_controller.cc': [
        'ManagedProfileCreationController::CreateManagedProfile(',
        'ManagedProfileCreationController::CreateManagedProfileForTesting(',
    ],
    'chrome/browser/security_events/BUILD.gn': ['"security_event_recorder_factory.cc"'],
    'chrome/browser/security_events/security_event_recorder_factory.cc': [
        'SecurityEventRecorderFactory::GetInstance()',
        'SecurityEventRecorderFactory::GetForProfile(',
    ],
    'components/browser_sync/BUILD.gn': ['"sync_to_signin_migration.cc"', '"sync_to_signin_migration.h"'],
    'components/browser_sync/sync_to_signin_migration.cc': [
        'void MaybeMigrateSyncingUserToSignedIn(',
        'void MaybeMigrateSyncingUserToSignedInAsync(',
    ],
    'content/browser/webauth/webauth_request_security_checker_impl.cc': [
        'caller_origin.DomainIs("google.com")',
        '!appid_url.has_ref()',
        'appid_url.EqualsIgnoringRef(gstatic_appid)',
        'appid_url.EqualsIgnoringRef(gstatic_corp_appid)',
    ],
    'content/browser/webauth/webauth_request_security_checker_impl.h': [
        'https://www.gstatic.com/securitykey/origins.json',
        'https://www.gstatic.com/securitykey/a/google.com/origins.json',
    ],
    'components/signin/internal/identity_manager/primary_account_mutator_impl.cc': [
        'pref_service_->GetBoolean(prefs::kSigninAllowed)',
    ],
    'chrome/browser/signin/account_consistency_mode_manager.cc': [
        'return AccountConsistencyMethod::kDice;',
        'registry->RegisterBooleanPref(prefs::kSigninAllowedOnNextStartup, true)',
    ],
    'components/signin/internal/identity_manager/primary_account_manager.cc': [
        'prefs->GetString(prefs::kGoogleServicesAccountId)',
        'prefs->GetBoolean(prefs::kGoogleServicesConsentedToSync)',
        'scoped_pref_commit.SetString(prefs::kGoogleServicesAccountId, account_id)',
        'scoped_pref_commit.SetBoolean(prefs::kGoogleServicesConsentedToSync,',
    ],
    'components/signin/internal/identity_manager/account_tracker_service.cc': [
        'pref_service_->GetList(prefs::kAccountInfo)',
        'ScopedListPrefUpdate update(pref_service_, prefs::kAccountInfo)',
        'dict->Merge(signin::SerializeAccountInfo(account_info))',
    ],
    'components/signin/internal/identity_manager/profile_oauth2_token_service.cc': [
        'registry->RegisterStringPref(prefs::kGoogleServicesSigninScopedDeviceId,',
    ],
    'components/signin/public/base/device_id_helper.cc': [
        'prefs->GetString(prefs::kGoogleServicesSigninScopedDeviceId)',
        'prefs->SetString(prefs::kGoogleServicesSigninScopedDeviceId,',
    ],
    'components/signin/public/base/BUILD.gn': ['"signin_pref_names.cc"', '"signin_pref_names.h"'],
    'components/signin/public/base/signin_pref_names.h': ['kSigninAllowed', 'kAccountInfo', 'kGoogleServicesAccountId'],
    'components/signin/public/base/signin_pref_names.cc': [
        'const char kAccountInfo[] = "account_info";',
        'const char kGoogleServicesAccountId[] = "google.services.account_id";',
    ],
    'components/sync/service/sync_prefs.cc': ['::prefs::kExplicitBrowserSignin', '::prefs::kPrefsThemesSearchEnginesAccountStorageEnabled'],
    'chrome/browser/ui/webui/settings/settings_ui.cc': ['GetBoolean(prefs::kSigninAllowed)'],
    'chrome/browser/ui/toolbar/app_menu_model.cc': ['info.should_build_signin_section = true;', 'AddTitle(info.title);'],
    'chrome/browser/sync/sync_service_factory.cc': [
        'builder.SetSecurityEventRecorder(SecurityEventRecorderFactory::GetForProfile(profile))',
        'DependsOn(SecurityEventRecorderFactory::GetInstance())',
        'std::make_unique<syncer::SyncServiceImpl>(std::move(init_params))',
        'sync_service->Initialize(CreateControllers(profile, sync_service.get()))',
        'account_password_store->OnSyncServiceInitialized(sync_service.get())',
        'pref_service->OnSyncServiceInitialized(sync_service.get())',
        'return sync_service;',
    ],
}
FORBIDDEN = {
    'chrome/test/base/testing_browser_process.h': [
        'speech_recognition_small_expert_model_installer',
        'SpeechRecognitionSmallExpertModelInstaller',
    ],
    'chrome/test/base/testing_browser_process.cc': [
        'speech_recognition_small_expert_model_installer',
        'SpeechRecognitionSmallExpertModelInstaller',
    ],
    'content/browser/webauth/webauth_request_security_checker_impl.cc': ['9oo91e.qjz9zk', '95tat1c.qjz9zk'],
    'content/browser/webauth/webauth_request_security_checker_impl.h': ['9oo91e.qjz9zk', '95tat1c.qjz9zk'],
    'components/signin/internal/identity_manager/primary_account_mutator_impl.cc': ['bool is_signin_allowed = false;'],
    'chrome/browser/ui/webui/settings/settings_ui.cc': ['AddBoolean("signinAllowed", false)'],
}

SECURITY_REQUIRED = {
    'components/web_package/BUILD.gn': [
        'static_library("web_package")',
        '"signed_web_bundles/signed_web_bundle_utils.cc"',
    ],
    'components/web_package/signed_web_bundles/signed_web_bundle_utils.cc': [
        'std::vector<uint8_t> CreateSignaturePayload(const SignedWebBundleSignatureData& data)',
        'CHECK(writer.WriteU64BigEndian(item.size()));',
        'AddItemToPayload(payload, data.unsigned_web_bundle_hash);',
        'AddItemToPayload(payload, data.integrity_block_cbor);',
        'AddItemToPayload(payload, data.attributes_cbor);',
    ],
    'components/web_package/signed_web_bundles/signed_web_bundle_utils.h': [
        'std::vector<uint8_t> CreateSignaturePayload(const SignedWebBundleSignatureData& data);',
    ],
    'chrome/app/etw_events/chrome_events_win.rc': [
        'LANGUAGE 0x9,0x1',
        '1 11 "MSG00001.bin"',
        '1 WEVT_TEMPLATE "chrome_events_winTEMP.BIN"',
    ],
    'chrome/browser/enterprise/signals/context_info_fetcher.cc': [
        'Profile* profile = Profile::FromBrowserContext(browser_context_);',
        'info.safe_browsing_protection_level = device_signals::GetSafeBrowsingProtectionLevel(profile->GetPrefs());',
        'info.password_protection_warning_trigger = device_signals::GetPasswordProtectionWarningTrigger(profile->GetPrefs());',
        'base::BindOnce(&ContextInfoFetcher::FetchAsyncSignals,',
        'std::move(callback)',
    ],
    'components/security_interstitials/content/security_interstitial_controller_client.h': [
        'const std::string GetExtendedReportingPrefName() const override;',
    ],
    'components/security_interstitials/content/security_interstitial_controller_client.cc': [
        'SecurityInterstitialControllerClient::GetExtendedReportingPrefName() const',
        'return prefs::kSafeBrowsingScoutReportingEnabled;',
    ],
    'components/security_interstitials/core/controller_client.h': [
        'virtual const std::string GetExtendedReportingPrefName() const = 0;',
    ],
    'components/security_interstitials/core/controller_client.cc': [
        'GetPrefService()->SetBoolean(GetExtendedReportingPrefName(), report);',
        'metrics_helper_->RecordUserInteraction(',
        'MetricsHelper::SET_EXTENDED_REPORTING_ENABLED',
        'MetricsHelper::SET_EXTENDED_REPORTING_DISABLED',
    ],
    'chrome/browser/BUILD.gn': ['"//chrome/browser/safe_browsing"'],
    'chrome/browser/safe_browsing/BUILD.gn': [
        'static_library("safe_browsing")', '"safe_browsing_service.cc"',
    ],
    'components/safe_browsing/core/common/BUILD.gn': [
        'static_library("safe_browsing_prefs")', '"safe_browsing_prefs.cc"',
    ],
    'components/safe_browsing/core/common/safe_browsing_prefs.cc': [
        'prefs::kSafeBrowsingEnabled, true,',
        'prefs::kSafeBrowsingEnhanced, false',
        'prefs::kSafeBrowsingScoutReportingEnabled, false',
    ],
    'chrome/browser/prefs/browser_prefs.cc': [
        'safe_browsing::RegisterLocalStatePrefs(registry)',
    ],
    'chrome/browser/browser_process_impl.cc': [
        'safe_browsing::SafeBrowsingServiceInterface::CreateSafeBrowsingService()',
        'safe_browsing_service_->Initialize()',
    ],
    'chrome/browser/safe_browsing/safe_browsing_service.cc': [
        'services_delegate_->Initialize()',
        'base::BindRepeating(&SafeBrowsingServiceImpl::RefreshState,',
    ],
    'chrome/browser/safe_browsing/services_delegate_desktop.cc': [
        'database_manager_ = CreateDatabaseManager()',
        'services_creator_->CreateDownloadProtectionService()',
        'database_manager_->StartOnUIThread(browser_url_loader_factory, config)',
    ],
    'components/safe_browsing/core/browser/client_side_detection_service_base.cc': [
        'network::SimpleURLLoader::Create(std::move(resource_request),',
        'loader->AttachStringForUpload(request_data, "application/octet-stream")',
    ],
    'components/resources/safe_browsing_resources.grdp': [
        'IDR_DOWNLOAD_FILE_TYPES_PB', 'download_file_types.pb',
    ],
    'components/safe_browsing/content/resources/BUILD.gn': [
        'action("make_file_types_protobuf")',
        'input_filename = "download_file_types.asciipb"',
    ],
    'components/safe_browsing/content/resources/download_file_types.asciipb': [
        'extension: "exe"',
    ],
    'chrome/browser/component_updater/registration.cc': [
        'RegisterFileTypePoliciesComponent(cus)',
    ],
    'chrome/browser/component_updater/file_type_policies_component_installer.cc': [
        'safe_browsing::FileTypePolicies::GetInstance()->PopulateFromDynamicUpdate(',
        'installer->Register(cus, base::OnceClosure())',
    ],
    'components/update_client/update_checker.cc': [
        'update_check_callback_ = std::move(update_check_callback)',
        '&UpdateCheckerImpl::CheckForUpdatesHelper', 'config_->UpdateUrl()',
    ],
    'components/download/internal/common/download_item_impl.cc': [
        'danger_type_ = danger_type;',
    ],
    'components/password_manager/core/browser/leak_detection/leak_detection_check_impl.cc': [
        'prefs.GetBoolean(prefs::kPasswordLeakDetectionEnabled)',
        'return is_leak_protection_on && !LeakDetectionCheck::IsURLBlockedByPolicy(',
    ],
    'components/password_manager/core/browser/leak_detection_delegate.cc': [
        'LeakDetectionCheck::CanStartLeakCheck(',
        'leak_factory_->TryCreateLeakCheck(', 'leak_check_->Start(',
    ],
    'chrome/browser/extensions/api/settings_private/prefs_util.cc': [
        '(*s_allowlist)[::prefs::kSafeBrowsingEnabled]',
        '(*s_allowlist)[::prefs::kSafeBrowsingEnhanced]',
        '(*s_allowlist)[password_manager::prefs::kPasswordLeakDetectionEnabled]',
    ],
    'chrome/browser/resources/settings/privacy_page/security/security_page.html': [
        'id="safeBrowsingSection"', 'passwordsLeakDetectionLabel',
    ],
    'chrome/browser/resources/settings/privacy_page/privacy_page_index.ts': [
        'this.showPage_(this.pageVisibility_.safetyHub)',
        "defaultViews.push('safetyHubEntryPoint')",
    ],
}


WEB_PACKAGE_BUILD = 'components/web_package/BUILD.gn'
WEB_PACKAGE_UTILS = 'components/web_package/signed_web_bundles/signed_web_bundle_utils'
WEB_PACKAGE_159 = {
    WEB_PACKAGE_BUILD: ['static_library("web_package")', 'source_set("web_package_rust_impl")'],
    WEB_PACKAGE_UTILS + '.cc': [
        '#include "components/web_package/signed_web_bundles/signed_web_bundle_utils.h"',
        '#include "components/web_package/signed_web_bundles/rust/signed_web_bundles_rust.h"',
        'namespace web_package { '
        'std::vector<uint8_t> CreateSignaturePayload(const SignedWebBundleSignatureData& data) { '
        'auto payload_rust = signed_web_bundles::rust::create_signature_payload('
        'data.unsigned_web_bundle_hash, data.integrity_block_cbor, data.attributes_cbor); '
        'return std::vector<uint8_t>(payload_rust.begin(), payload_rust.end()); } }',
    ],
    WEB_PACKAGE_UTILS + '.h': [
        'struct SignedWebBundleSignatureData { '
        'base::raw_span<const uint8_t> unsigned_web_bundle_hash; '
        'base::raw_span<const uint8_t> integrity_block_cbor; '
        'base::raw_span<const uint8_t> attributes_cbor; };',
        *SECURITY_REQUIRED[WEB_PACKAGE_UTILS + '.h'],
    ],
}


def _verify_web_package_159_gn(source: str):
    """Check the two direct GN edges in the pinned 159 graph before Ninja."""
    source = re.sub(r'(?m)#.*$', '', source)
    unit = '"signed_web_bundles/signed_web_bundle_utils.cc"'
    bindings = '"//components/web_package/signed_web_bundles/rust:signed_web_bundles_rust_bindings"'

    def target(kind, name):
        # These two targets are unconditional and contain no nested scopes.
        matches = list(re.finditer(r'(?m)^' + kind + r'\("' + name + r'"\)\s*\{([^{}]*)\}', source))
        if len(matches) != 1:
            raise ValueError('missing or ambiguous target ' + name)
        prefix = source[:matches[0].start()]
        if prefix.count('{') != prefix.count('}'):
            raise ValueError('conditional target ' + name)
        return matches[0][1]

    def edge(block, field, value):
        assignments = re.findall(r'(?m)^\s*' + field + r'\s*([+-]?=)\s*\[([^\]]*)\]', block)
        if (len(assignments) != 1 or assignments[0][0] != '='
                or [item.strip() for item in assignments[0][1].split(',')].count(value) != 1):
            raise ValueError('missing or duplicate ' + field + ' entry ' + value)

    library = target('static_library', 'web_package')
    implementation = target('source_set', 'web_package_rust_impl')
    edge(library, 'deps', '":web_package_rust_impl"')
    edge(implementation, 'sources', unit)
    edge(implementation, 'deps', bindings)
    if source.count(unit) != 1:
        raise ValueError('duplicate signature payload implementation')


def function_body(source: str, name: str) -> str:
    match = re.search(re.escape(name) + r'\s*\([^;{}]*\)\s*(?:const\s*)?\{', source)
    if not match:
        raise ValueError('Security implementation is missing: ' + name)
    depth = 1
    for end in range(match.end(), len(source)):
        depth += (source[end] == '{') - (source[end] == '}')
        if depth == 0:
            return source[match.end():end]
    raise ValueError('Incomplete security implementation: ' + name)


def verify(src: Path, *, require_security=False, require_lite_retirement=False):
    requirements = {name: list(required) for name, required in REQUIRED.items()}
    if require_security:
        for name, required in SECURITY_REQUIRED.items():
            requirements.setdefault(name, []).extend(required)
    return verify_requirements(src, requirements, require_security=require_security,
                               require_lite_retirement=require_lite_retirement)


def verify_requirements(src: Path, requirements, *, require_security, require_lite_retirement=False,
                        web_package_159=False):
    errors = []
    if web_package_159:
        if not require_security or any(not set(tokens).issubset(requirements.get(path, ()))
                                       for path, tokens in WEB_PACKAGE_159.items()):
            raise ValueError('Missing Windows 159 Web Bundle security requirements')
    for name, required in requirements.items():
        path = src / name
        if not path.is_file():
            errors.append(name + ': missing source')
            continue
        # Domain restoration intentionally leaves comment-only substitutions
        # untouched to preserve incremental builds. Check executable code only.
        text = path.read_text(encoding='utf-8')
        if path.suffix == '.gn':
            text = re.sub(r'(?m)^\s*#.*$', '', text)
        source = CPP_TOKENS.sub(lambda token: '' if token.group('comment') else token[0], text)
        if require_security:
            if web_package_159 and name == WEB_PACKAGE_BUILD:
                try:
                    _verify_web_package_159_gn(source)
                except ValueError as error:
                    errors.append(name + ': ' + str(error))
            elif web_package_159 and name == WEB_PACKAGE_UTILS + '.cc':
                if (source.count('CreateSignaturePayload') != 1 or
                        re.search(r'(?m)^\s*#(?!include\b)', source)):
                    errors.append(name + ': ambiguous or disabled Rust payload adapter')
            elif name == WEB_PACKAGE_BUILD:
                # The upstream Windows adaptation leaves a disconnected Rust
                # source set containing this filename. Require the C++ fallback
                # in the library actually consumed by the native test harness.
                library = re.search(r'(?ms)^static_library\("web_package"\)\s*\{(.*?)^\}', source)
                sources = re.search(r'\bsources\s*=\s*\[([^\]]*)\]', library[1]) if library else None
                if not sources or sources[1].count('"signed_web_bundles/signed_web_bundle_utils.cc"') != 1:
                    errors.append(name + ': signature payload implementation is not linked exactly once in web_package')
            if name == 'chrome/browser/enterprise/signals/context_info_fetcher.cc':
                if re.search(r'\bGetEnterpriseProfileId\s*\(|\benterprise_profile_id\s*=|\bProfileIdServiceFactory::GetForProfile\s*\(', source):
                    errors.append(name + ': enterprise profile identifier collection was unintentionally restored')
            if name in ('chrome/browser/safe_browsing/BUILD.gn',
                        'components/safe_browsing/core/common/BUILD.gn') and re.search(r'\bif\s*\(\s*false\s*\)', source):
                errors.append(name + ': security build target is disabled')
            if name.endswith('/leak_detection_check_impl.cc'):
                body = function_body(source, 'LeakDetectionCheck::CanStartLeakCheck')
                if re.search(r'\breturn\s+(?:false|true)\s*;', body):
                    errors.append(name + ': password leak checking or its policy gate is bypassed')
            if name.endswith('/download_item_impl.cc'):
                body = function_body(source, 'DownloadItemImpl::SetDangerType')
                if re.search(r'danger_type_\s*=\s*(?:download::)?DOWNLOAD_DANGER_TYPE_NOT_DANGEROUS', body):
                    errors.append(name + ': download danger classification is discarded')
            if name == 'components/update_client/update_checker.cc':
                body = function_body(source, 'UpdateCheckerImpl::CheckForUpdates')
                if re.match(r'\s*(?:if\s*\(\s*\(?\s*true\s*\)?\s*\)\s*)?return\s*;', body):
                    errors.append(name + ': security component update requests are disabled')
            if name == 'components/security_interstitials/core/controller_client.cc':
                body = function_body(source, 'ControllerClient::SetReportingPreference')
                if re.search(r'\b(?:return|if)\b', body):
                    errors.append(name + ': native reporting preference write is bypassed or guarded')
        source = re.sub(r'\s+', '', source)
        for text in required:
            if re.sub(r'\s+', '', text) not in source:
                errors.append(name + ': missing required Google-service implementation')
        for text in FORBIDDEN.get(name, []):
            if re.sub(r'\s+', '', text) in source:
                errors.append(name + ': Google-service implementation remains disabled or substituted')
    if require_lite_retirement:
        try:
            from .lite_retirement import verify_retirement
        except ImportError:
            from lite_retirement import verify_retirement
        try:
            verify_retirement(src)
        except ValueError as error:
            errors.append(str(error))
    if errors:
        raise ValueError('\n'.join(errors))
    return list(requirements)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('src', type=Path)
    parser.add_argument('--security', action='store_true')
    parser.add_argument('--lite-retirement', action='store_true')
    args = parser.parse_args()
    checked = verify(args.src, require_security=args.security,
                     require_lite_retirement=args.lite_retirement)
    print(f'Sign-in and persistence source checks passed ({len(checked)} files; cloud access not tested)')
