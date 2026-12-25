"""Checks for the Windows 159 browser services and native widget port."""
import json
from pathlib import Path

if __package__:
    from . import verify_google_services_source as services
    from .verify_native_browser_source import body, compact, read, require, verify_security_sync_prefs
else:
    import verify_google_services_source as services
    from verify_native_browser_source import body, compact, read, require, verify_security_sync_prefs


# Original 158 source paths and their Windows 159 equivalents. The same
# translation applies to the release inventory, patch targets and service checks.
SOURCE_MOVES = {
    "chrome/browser/resources/settings/privacy_page/personalization_options.html": "chrome/browser/resources/settings/privacy_page/personalization_options.html.ts",
    "chrome/browser/resources/settings/privacy_page/privacy_page.html": "chrome/browser/resources/settings/privacy_page/privacy_page.html.ts",
    "chrome/browser/resources/settings/privacy_page/security/security_page.html": "chrome/browser/resources/settings/privacy_page/security/security_page.html.ts",
    "chrome/browser/safe_browsing/advanced_protection_status_manager_desktop.cc": "chrome/browser/safe_browsing/advanced_protection/advanced_protection_status_manager_desktop.cc",
    "chrome/browser/safe_browsing/advanced_protection_status_manager_unittest.cc": "chrome/browser/safe_browsing/advanced_protection/advanced_protection_status_manager_unittest.cc",
    "chrome/browser/safe_browsing/chrome_password_protection_service.cc": "chrome/browser/safe_browsing/password_protection/chrome_password_protection_service.cc",
    "chrome/browser/safe_browsing/chrome_password_protection_service.h": "chrome/browser/safe_browsing/password_protection/chrome_password_protection_service.h",
    "chrome/browser/safe_browsing/chrome_password_protection_service_browsertest.cc": "chrome/browser/safe_browsing/password_protection/chrome_password_protection_service_browsertest.cc",
    "chrome/browser/safe_browsing/chrome_password_protection_service_sync_browsertest.cc": "chrome/browser/safe_browsing/password_protection/chrome_password_protection_service_sync_browsertest.cc",
    "chrome/browser/safe_browsing/chrome_safe_browsing_blocking_page_factory.cc": "chrome/browser/safe_browsing/interstitials/chrome_safe_browsing_blocking_page_factory.cc",
    "chrome/browser/safe_browsing/generated_safe_browsing_pref.cc": "chrome/browser/safe_browsing/settings/generated_safe_browsing_pref.cc",
    "chrome/browser/safe_browsing/generated_safe_browsing_pref.h": "chrome/browser/safe_browsing/settings/generated_safe_browsing_pref.h",
    "chrome/browser/safe_browsing/safe_browsing_blocking_page_test.cc": "chrome/browser/safe_browsing/interstitials/safe_browsing_blocking_page_test.cc",
    "chrome/browser/safe_browsing/url_lookup_service_factory.cc": "chrome/browser/safe_browsing/realtime/url_lookup_service_factory.cc",
    "chrome/browser/ui/views/safe_browsing/password_reuse_modal_warning_dialog.cc": "chrome/browser/ui/views/safe_browsing/password_protection/password_reuse_modal_warning_dialog.cc",
    "chrome/browser/ui/views/safe_browsing/password_reuse_modal_warning_dialog.h": "chrome/browser/ui/views/safe_browsing/password_protection/password_reuse_modal_warning_dialog.h",
    "components/dom_distiller/content/browser/dom_distiller_viewer_source.cc": "components/web_distiller/content/browser/web_distiller_viewer_source.cc",
    "components/dom_distiller/core/html/preview.html": "components/web_distiller/core/html/preview.html",
    "components/safe_browsing/content/browser/base_blocking_page.cc": "components/safe_browsing/content/browser/interstitials/base_blocking_page.cc",
    "components/safe_browsing/content/browser/safe_browsing_navigation_observer_manager.cc": "components/safe_browsing/content/browser/navigation_observer/safe_browsing_navigation_observer_manager.cc",
    "components/safe_browsing/content/browser/ui_manager.cc": "components/safe_browsing/content/browser/interstitials/ui_manager.cc",
    "components/safe_browsing/content/browser/ui_manager_unittest.cc": "components/safe_browsing/content/browser/interstitials/ui_manager_unittest.cc",
    "components/safe_browsing/content/resources/BUILD.gn": "components/safe_browsing/content/resources/download_file_types/BUILD.gn",
    "components/safe_browsing/content/resources/download_file_types.asciipb": "components/safe_browsing/content/resources/download_file_types/download_file_types.asciipb",
    "components/safe_browsing/content/resources/empty_file_type_policy.pb": "components/safe_browsing/content/resources/download_file_types/empty_file_type_policy.pb",
    "components/safe_browsing/core/browser/ping_manager.cc": "components/safe_browsing/core/browser/ping_manager/ping_manager.cc",
    "components/safe_browsing/core/browser/safe_browsing_metrics_collector.cc": "components/safe_browsing/core/browser/metrics_collector/safe_browsing_metrics_collector.cc"
}


def relocated(path):
    return SOURCE_MOVES.get(path, path)


def service_requirements():
    # The release's voice-mode tests are a separate suite from browser services.
    voice_files = {'base/BUILD.gn', 'base/uxr_surface_modes_test_main.cc', 'content/browser/speech/tts_win.cc'}
    required = {name: list(tokens) for name, tokens in services.REQUIRED.items() if name not in voice_files}
    for name, tokens in (services.SECURITY_REQUIRED | services.WEB_PACKAGE_159).items():
        required.setdefault(name, []).extend(tokens)
    # Chromium 159 now owns the small extension test target and uses its fully qualified label.
    deps = required['chrome/browser/extensions/BUILD.gn']
    deps[deps.index('public_deps = [ ":test_extension_system" ]')] = (
        'public_deps = [ "//chrome/browser/extensions:test_extension_system" ]')
    # Chromium 159 removed the prefs/themes account-storage rollout flag.
    # Verify the resulting defaults and both per-account sign-in checks.
    sync = required['components/sync/service/sync_prefs.cc']
    sync.remove('::prefs::kPrefsThemesSearchEnginesAccountStorageEnabled')
    sync.extend([
        'return SigninPrefs(pref_service).GetBookmarksExplicitBrowserSignin(gaia_id);',
        'return SigninPrefs(pref_service).GetExtensionsExplicitBrowserSignin(gaia_id);',
        'case UserSelectableType::kPreferences: case UserSelectableType::kThemes: '
        'case UserSelectableType::kApps: case UserSelectableType::kProductComparison: '
        'case UserSelectableType::kCookies: return true;',
    ])
    return {relocated(name): tokens for name, tokens in required.items()}


def verify_build(src: Path) -> list[str]:
    path = 'components/BUILD.gn'
    label = '"//components/enterprise/connectors/core:cloud_content_scanning_unit_tests"'
    aggregate = read(src, path)
    if aggregate.count(label) != 1:
        raise ValueError('Cloud content scanning tests must appear exactly once in ' + path)
    require(aggregate, ['if (enterprise_cloud_content_analysis || is_android) { deps += [ ' + label + ' ] }'], path)
    test_graph = 'chrome/browser/extensions/BUILD.gn'
    if read(src, test_graph).count('source_set("test_extension_system")') != 1:
        raise ValueError('Duplicate or missing Chromium 159 extension test target')
    return [path, test_graph]


def verify_store(src: Path) -> list[str]:
    definitions = 'third_party/search_engines_data/resources/definitions/prepopulated_engines.json'
    lines = read(src, definitions).splitlines()
    engine = json.loads('\n'.join(line for line in lines if not line.lstrip().startswith('//')))['elements']['google']
    if (engine['keyword'] != 'google.com' or '{searchTerms}' not in engine['search_url']
            or not engine['suggest_url'].startswith('{google:baseSuggestURL}') or '{searchTerms}' not in engine['suggest_url']):
        raise ValueError('Missing native search or suggestion template')
    methods = [
        ('components/search_engines/template_url.cc', 'TemplateURLRef::HasGoogleBaseURLs',
         ['return std::ranges::any_of(replacements_', 'replacement.type == GOOGLE_BASE_URL ||',
          'replacement.type == GOOGLE_BASE_SUGGEST_URL']),
        ('chrome/browser/extensions/chrome_content_browser_client_extensions_part.cc', 'GetOriginsRequiringDedicatedProcess',
         ['list.push_back(url::Origin::Create(extension_urls::GetWebstoreLaunchURL()));',
          'list.push_back(url::Origin::Create(extension_urls::GetNewWebstoreLaunchURL()));']),
        ('chrome/browser/extensions/chrome_content_verifier_delegate.cc', 'ChromeContentVerifierDelegate::IsFromWebstore',
         ['if (!InstallVerifier::IsFromStore(extension, context_))', 'if (extension_management->GetEffectiveUpdateURL(extension) != '
          'extension_urls::GetDefaultWebstoreUpdateUrl()) { return false; }']),
        ('extensions/browser/webstore_installer.cc', 'WebstoreInstaller::StartCrxInstaller',
         ['crx_installer_->set_expected_id(approval->extension_id);']),
    ]
    for path, method, tokens in methods:
        require(body(read(src, path), method), tokens, path)
    return [definitions, *(path for path, _, _ in methods)]


def verify_popup(src: Path, *, complete=False) -> list[str]:
    directory = 'third_party/blink/renderer/core/frame/'
    widget = directory + 'web_frame_widget_impl.cc'
    header = directory + 'web_frame_widget_impl.h'
    emulator = directory + 'screen_metrics_emulator.cc'
    test = directory + 'web_frame_widget_test.cc'
    result_type = 'bool' if complete else 'void'
    require(read(src, header), [result_type + ' ApplyVisualPropertiesSizing(const VisualProperties& visual_properties);'], header)
    require(read(src, widget), [result_type + ' WebFrameWidgetImpl::ApplyVisualPropertiesSizing(const VisualProperties& visual_properties)'], widget)
    sizing = compact(body(read(src, widget), 'WebFrameWidgetImpl::ApplyVisualPropertiesSizing'))
    measure = 'widget_base_->BlinkSpaceToFlooredDIPs(size_.value_or(gfx::Size()))'
    delivery = 'DeviceEmulator()->UpdateVisualProperties(visual_properties,compositor_rect);'
    if measure not in sizing or delivery not in sizing or sizing.index(measure) > sizing.index(delivery):
        raise ValueError('Popup surface delivery must follow content measurement')
    require(sizing, ['auto_resize ? new_compositor_viewport_pixel_rect : visual_properties.compositor_viewport_pixel_rect'], widget)
    require(body(read(src, widget), 'WebFrameWidgetImpl::SetScreenInfoAndSize'),
            ['if (!AutoResizeMode()) { Resize(widget_base_->DIPsToCeiledBlinkSpace(widget_size_in_dips)); }'], widget)
    # Chromium 159 exposes the original scale directly. The compositor must
    # still use the native scale even while Blink exposes an emulated screen.
    require(body(read(src, widget), 'WebFrameWidgetImpl::DidAutoResize'), [
        'gfx::ScaleToCeiledSize(gfx::Rect(size_in_dips).size(), GetOriginalDeviceScaleFactor())',
        'widget_base_->UpdateCompositorViewportRect(size_with_dsf);'], widget)
    require(body(read(src, widget), 'WebFrameWidgetImpl::GetOriginalDeviceScaleFactor'), [
        'return widget_base_->GetOriginalDeviceScaleFactor();'], widget)
    base = 'third_party/blink/renderer/platform/widget/widget_base.cc'
    require(body(read(src, base), 'WidgetBase::GetOriginalDeviceScaleFactor'), [
        'return client_->GetOriginalScreenInfos().current().device_scale_factor;'], base)
    guards = (['!frame_widget_->IsScreenUpdateCurrent(update_sequence + 1)',
               '++frame_widget_->visual_properties_update_sequence_;'] if complete else
              ['visual_properties_generation_ != generation'])
    require(body(read(src, emulator), 'ScreenMetricsEmulator::UpdateVisualProperties'),
            ['frame_widget_->DeviceEmulator() != this', *guards,
             'frame_widget_->UpdateSurfaceAndCompositorRect(visual_properties.local_surface_id.value_or(viz::LocalSurfaceId()), '
             'compositor_viewport_pixel_rect);'], emulator)
    require(read(src, test), ['EmulatedAutoResizePreservesMeasuredViewport', 'frame_widget.DisableDeviceEmulation()',
                              'EXPECT_EQ(content_size, widget->Size())'], test)
    return [widget, header, emulator, test, base]


def verify_full_feature_links(src: Path) -> list[str]:
    widget = 'third_party/blink/renderer/core/frame/web_frame_widget_impl.cc'
    code = read(src, widget)
    require(body(code, 'WebFrameWidgetImpl::UpdateVisualProperties'), [
        'if (!ApplyVisualPropertiesSizing(visual_properties)) { ++visual_properties_update_sequence_; return; }',
        'if (ForTopMostMainFrame() && !uxr_display_initialized_)',
        'uxr_display_initialized_ = true;', 'const auto display = base::UxrConfig::GetInstance().Display();',
        'if (display.enabled() && !DeviceEmulator())',
        'params.screen_size = gfx::Size(display.width, display.height);',
        'params.device_scale_factor = static_cast<float>(display.device_scale_factor);',
        'EnableDeviceEmulation(params, mojom::blink::DeviceEmulationCacheBehavior::kClearCache);'], widget)
    require(body(code, 'WebFrameWidgetImpl::ApplyVisualPropertiesSizing'), [
        'inherited_emulated_screen_infos_ = visual_properties.emulated_screen_infos;',
        'return IsScreenUpdateCurrent(initial_sequence + 2);', 'return IsScreenUpdateCurrent(update_sequence);'], widget)
    require(body(code, 'WebFrameWidgetImpl::GetScreenInfos'), [
        '!device_emulator_ && inherited_emulated_screen_infos_',
        'if (auto orientation = ScreenOrientationOverride())'], widget)
    require(body(code, 'WebFrameWidgetImpl::GetEmulatedScreenInfos'), [
        'inherited_emulated_screen_infos_ || ScreenOrientationOverride()', 'return GetScreenInfos();',
        'return std::nullopt;'], widget)
    require(body(code, 'WebFrameWidgetImpl::IsScreenUpdateCurrent'), [
        'widget_base_ && !widget_base_->WillBeDestroyed() && local_root_',
        'screen_update_sequence_ == sequence'], widget)
    original = body(code, 'WebFrameWidgetImpl::GetOriginalScreenInfos')
    require(original, ['device_emulator_->original_screen_infos()', 'widget_base_->screen_infos()'], widget)
    if 'inherited_emulated_screen_infos_' in original:
        raise ValueError('The native layout/input screen must not use the emulated web screen')
    header = 'third_party/blink/renderer/core/frame/web_frame_widget_impl.h'
    base = 'third_party/blink/renderer/platform/widget/widget_base.cc'
    remote = 'third_party/blink/renderer/core/frame/web_remote_frame_impl.cc'
    screens = ('(const display::ScreenInfos& previous_original_screen_infos, '
               'const display::ScreenInfos& previous_effective_screen_infos)')
    require(read(src, header), ['void DidUpdateSurfaceAndScreen' + screens + ' override;',
                                'std::optional<display::ScreenInfos> GetEmulatedScreenInfos();'], header)
    require(code, ['void WebFrameWidgetImpl::DidUpdateSurfaceAndScreen' + screens + ' {'], widget)
    require(body(read(src, base), 'WidgetBase::UpdateSurfaceAndScreenInfo'), [
        'const display::ScreenInfos previous_effective_screen_infos = screen_infos_;',
        'client_->DidUpdateSurfaceAndScreen(previous_original_screen_infos, previous_effective_screen_infos); '
        'if (!weak_this || will_be_destroyed_) { return; } '
        'if (client_->FrameWidget()) { client_->OrientationChanged(); }'], base)
    require(body(code, 'WebFrameWidgetImpl::DidUpdateSurfaceAndScreen'), [
        'const uint64_t update_sequence = ++screen_update_sequence_;',
        'const display::ScreenInfos web_screen_infos = GetScreenInfos();',
        'last_web_exposed_screen_infos_.value_or(previous_effective_screen_infos);',
        'last_web_exposed_screen_infos_ = web_screen_infos;',
        'Screen::AreWebExposedScreenPropertiesEqual(previous_web_screen_infos.current(), web_screen_infos.current())',
        'screen->DispatchEvent(*Event::Create(event_type_names::kChange)); } '
        'if (!IsScreenUpdateCurrent(update_sequence)) { return; }',
        'remote_frame->DidChangeScreenInfos(original_screen_infos, emulated_screen_infos);'], widget)
    require(body(read(src, remote), 'WebRemoteFrameImpl::InitializeFrameVisualProperties'), [
        'visual_properties.screen_infos = ancestor_widget->GetOriginalScreenInfos();',
        'visual_properties.emulated_screen_infos = ancestor_widget->GetEmulatedScreenInfos();'], remote)
    emulator = 'third_party/blink/renderer/core/frame/screen_metrics_emulator.cc'
    require(body(read(src, emulator), 'ScreenMetricsEmulator::Apply'), [
        'base::UxrConfig::GetInstance().Display()', 'display.available_width', 'display.available_height'], emulator)
    test = 'third_party/blink/renderer/core/frame/web_frame_widget_test.cc'
    require(read(src, test), [
        'EmulatedScreenInheritanceAndOwnPriority', 'EmulatedScreenMojoRoundTripAndClear',
        'EmulatedScreenOrientationDetachDuringNotification', 'EmulatedScreenOrientationOnlyHostRotationAndClear',
        'EmulatedScreenOrientationReentryKeepsLatestSize', 'EmulatedScreenOrientationRefreshPreservesNativeState',
        'EmulatedScreenPreservesNativeLayoutAndInputScale', 'EmulatedAutoResizePreservesMeasuredViewport',
        'EmulatedScreenInitialNestedPropagationAndClear', 'EmulatedScreenOrientationEventsAndOwnOverride',
        'EmulatedScreenOwnOrientationReentry', 'EmulatedScreenOwnVisualPropertiesReentry',
        'PixelDeltasWithExternalPageScale', 'PageDeltasKeepExistingNormalization',
        'ReenterWhileExiting)', 'ReenterWhileExitingDenied)', 'ReenterWhileExitingCoalesced)',
        'ReenterWhileExitingCoalescedWithSecondExit)'], test)
    main = 'chrome/browser/chrome_browser_main.cc'
    startup = read(src, main)
    require(body(startup, 'UxrRequiredGpuMatches'), [
        'info.active_gpu()', '!info.gl_renderer.empty()', 'active.active',
        'gl::ANGLEImplementation::kD3D11', 'active.luid.HighPart == high', 'active.luid.LowPart == low'], main)
    require(body(startup, 'UxrPrepareRequiredGpu'), [
        'receipt.IsAbsolute()', 'nonce.size() != 32', 'if (!waiter.Wait())',
        'content::GpuDataManager::GetInstance()->GetGPUInfo()', 'if (!UxrRequiredGpuMatches(info))'], main)
    require(body(startup, 'ChromeBrowserMainParts::PreMainMessageLoopRunImpl'), [
        'if (!UxrPrepareRequiredGpu())', 'return content::RESULT_CODE_GPU_DEAD_ON_ARRIVAL;'], main)
    return [widget, header, base, remote, emulator, test, main]


def verify(src: Path, *, complete=False) -> dict:
    checks = {
        'googleServicesAndProtection': services.verify_requirements(
            src, service_requirements(), require_security=True, web_package_159=True),
        'securityPreferenceMetadata': verify_security_sync_prefs(src),
        'nativeBuildTargets': verify_build(src),
        'searchAndExtensionStore': verify_store(src),
        'extensionPopup': verify_popup(src, complete=complete),
    }
    if complete:
        checks['fullScreenAndGpuConnections'] = verify_full_feature_links(src)
    return checks
