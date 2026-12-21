#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
mkdir -p target/session-tests
module_cache=$(cd target && pwd -P)/swift-module-cache
build_test() {
    name="$1"
    shift
    xcrun swiftc -swift-version 6 -warnings-as-errors -parse-as-library \
        -module-cache-path "$module_cache" "$@" "macos/tests/$name.swift" \
        -o "target/session-tests/$name"
}
if [ "${1:-}" = --live-credential-visibility ]; then
    build_test CredentialFieldTests macos/CredentialField.swift
    exec target/session-tests/CredentialFieldTests
fi
build_preferences_test() {
    build_test "$@" macos/MountPreferences.swift macos/PasswordCache.swift macos/WorkerSocket.swift
}
build_volume_test() {
    build_preferences_test "$@" macos/MountSession.swift macos/CreateDisk.swift \
        macos/DiskPicker.swift macos/HiddenProtection.swift macos/AddFiles.swift macos/VolumeKeyfiles.swift \
        macos/WorkerRequest.swift macos/SecurityToken.swift macos/CreationEntropy.swift macos/CreationEntropyControl.swift \
        macos/MountCredentialDefaults.swift macos/CredentialField.swift macos/EMVKeyfilePicker.swift macos/MountTokenSessions.swift
}
build_favorites_test() {
    build_volume_test "$@" macos/VolumeManager.swift macos/VeraCryptFavoritesXML.swift macos/Favorites.swift macos/VolumeHistory.swift macos/FavoriteMountBatch.swift
}
build_test DiskPickerTests macos/DiskPicker.swift
build_test WindowPrivacyTests macos/WindowPrivacy.swift
build_test LoginItemTests macos/LoginItem.swift
build_test GlobalShortcutTests macos/GlobalShortcuts.swift
build_volume_test VolumeInactivityTests macos/VolumeManager.swift macos/VolumeInactivity.swift
build_favorites_test FavoritesTests
build_favorites_test VolumeHistoryTests
build_favorites_test VeraCryptProfileTests macos/VeraCryptProfile.swift macos/BackgroundPreferences.swift macos/LoginItem.swift macos/WindowPrivacy.swift
build_test FavoritesXMLTests macos/VeraCryptFavoritesXML.swift
build_preferences_test KeyfileGeneratorTests macos/KeyfileGenerator.swift macos/CreationEntropyControl.swift macos/CreationEntropy.swift
build_preferences_test CreationEntropyTests macos/CreationEntropy.swift
build_preferences_test DiagnosticsTests macos/EncryptionDiagnostics.swift
build_test FileImportTests macos/AddFiles.swift
build_volume_test HeaderToolsTests macos/HeaderTools.swift
build_favorites_test HiddenVolumeTests macos/HeaderTools.swift macos/HiddenVolume.swift
build_volume_test SessionTests
build_volume_test PasswordCacheTests
build_favorites_test AutoMountDevicesTests macos/AutoMountDevices.swift macos/AppSessions.swift
build_favorites_test SecurityTokenTests macos/HeaderTools.swift macos/HiddenVolume.swift macos/tests/TokenVolumeInterop.swift
target/session-tests/DiskPickerTests
target/session-tests/WindowPrivacyTests
target/session-tests/LoginItemTests
target/session-tests/GlobalShortcutTests
target/session-tests/VolumeInactivityTests
target/session-tests/AutoMountDevicesTests "$@"
target/session-tests/FileImportTests
target/session-tests/PasswordCacheTests "$@"
target/session-tests/HeaderToolsTests "$@"
target/session-tests/HiddenVolumeTests "$@"
target/session-tests/SecurityTokenTests "$@"
target/session-tests/FavoritesTests "$@"
target/session-tests/VolumeHistoryTests "$@"
target/session-tests/VeraCryptProfileTests "$@"
target/session-tests/FavoritesXMLTests
target/session-tests/KeyfileGeneratorTests "$@"
target/session-tests/CreationEntropyTests "$@"
target/session-tests/DiagnosticsTests "$@"
build_volume_test AppSessionsTests macos/VolumeManager.swift macos/AppSessions.swift
build_volume_test BackgroundTests macos/BackgroundPreferences.swift macos/LoginItem.swift macos/BackgroundController.swift macos/BackgroundWindows.swift macos/VolumeInactivity.swift macos/VolumeManager.swift
target/session-tests/BackgroundTests
target/session-tests/AppSessionsTests "$@"
exec target/session-tests/SessionTests "$@"
