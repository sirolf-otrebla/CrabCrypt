import AppKit
import SwiftUI

struct BackgroundMenu: View {
    @ObservedObject var preferences: BackgroundPreferences
    @ObservedObject var favorites: FavoritesStore
    @ObservedObject var manager: VolumeManager
    @ObservedObject var favoriteMountBatch: FavoriteMountBatch
    let onMountFavorites: @MainActor (FavoriteVolume?) -> Void
    let onMenuView: @MainActor (NSView) -> Void
    let onShowHide: () -> Void
    let onSettings: () -> Void
    let operationsBusy: () -> Bool

    @Environment(\.openWindow) private var openWindow
    @State private var hasVisibleWindow = false
    @State private var favoritesError: String?

    var body: some View {
        ViewThatFits(in: .vertical) {
            items
            ScrollView { items }
        }
        .frame(width: 360)
        .frame(maxHeight: 460)
        .background(MenuPanelObserver(onCreate: onMenuView) { window in
            hasVisibleWindow = !NSApp.isHidden && NSApp.windows.contains {
                $0 !== window && $0.canBecomeMain && $0.styleMask.contains(.titled) && $0.isVisible && !$0.isMiniaturized
            }
            do { try favorites.reload(); favoritesError = nil }
            catch { favoritesError = error.localizedDescription }
            await manager.refresh()
        })
    }

    private var items: some View {
        VStack(alignment: .leading, spacing: 3) {
            action(hasVisibleWindow ? "Hide CrabCrypt" : "Show CrabCrypt", requiresIdle: false, onShowHide)
            Divider()
            if favoriteMountBatch.running {
                action("Stop Mounting Favorites", requiresIdle: false, favoriteMountBatch.cancel)
            } else {
                action("Mount All Favorites") { onMountFavorites(nil) }
                    .disabled(favorites.favorites.isEmpty || favoritesError != nil)
            }
            action("Eject All") { eject(nil) }
                .disabled(!manager.inventoryComplete || manager.volumes.isEmpty || manager.isEjecting())

            if preferences.options.showFavoriteItems && !favorites.favorites.isEmpty {
                Divider()
                ForEach(favorites.favorites) { favorite in
                    action("Mount \(favoriteLabel(favorite))") { onMountFavorites(favorite) }
                        .disabled(favoritesError != nil || favoriteMountBatch.running)
                }
            }

            if preferences.options.showOpenItems {
                let mounted = manager.volumes.filter(\.canOpenInFinder)
                if !mounted.isEmpty {
                    Divider()
                    ForEach(mounted) { volume in
                        action("Open \(volumeLabel(volume))") { open(volume) }
                            .disabled(manager.isWaitingForSlot(volume) || manager.isEjecting(volume))
                    }
                }
            }

            if preferences.options.showEjectItems && !manager.volumes.isEmpty {
                Divider()
                ForEach(manager.volumes) { volume in
                    let label: LocalizedStringKey = manager.isEjecting(volume)
                        ? "Ejecting \(volumeLabel(volume))…" : "Eject \(volumeLabel(volume))"
                    action(label) { eject(volume) }.disabled(manager.isWaitingForSlot(volume) || manager.isEjecting(volume))
                }
            }
            if let favoritesError { Text(favoritesError).foregroundStyle(.red) }
            if manager.refreshing { Text("Checking mounted volumes…").foregroundStyle(.secondary) }
            if let error = manager.listError { Text(error).foregroundStyle(.red) }
            Divider()
            action("Settings…", onSettings)
            action("Quit CrabCrypt") { NSApp.terminate(nil) }
        }
        .buttonStyle(.borderless)
        .padding(8)
    }

    private var controlsBusy: Bool { operationsBusy() || manager.working || NSApp.modalWindow != nil }

    private static func activeStatusButton(in view: NSView) -> NSStatusBarButton? {
        if let button = view as? NSStatusBarButton, button.state == .on { return button }
        return view.subviews.lazy.compactMap(activeStatusButton(in:)).first
    }

    private func action(_ title: LocalizedStringKey, requiresIdle: Bool = true, _ perform: @escaping () -> Void) -> some View {
        Button {
            guard !requiresIdle || !controlsBusy else { return }
            // Close through the status button so its selected state stays in sync with the panel.
            NSApp.windows.lazy.compactMap(\.contentView).compactMap(Self.activeStatusButton(in:)).first?.performClick(nil)
            perform()
        } label: {
            Text(title).lineLimit(2).truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
        }.help(title).disabled(requiresIdle && controlsBusy)
    }

    private func volumeLabel(_ volume: ListedVolume) -> String {
        volume.canOpenInFinder ? "\(volume.mountPoint) (\(volume.source))" : volume.source
    }

    private func favoriteLabel(_ favorite: FavoriteVolume) -> String {
        let source = switch favorite.source {
        case .file(let url): url.path
        case .disk(let name, _): favorite.lastDevicePath ?? name
        case .unverifiedDisk(let path): path
        }
        return favorite.mountFolder.map { "\(source) (\($0.path))" } ?? source
    }

    private func open(_ volume: ListedVolume) {
        Task {
            guard !controlsBusy else { return }
            await manager.showInFinder(volume)
            if manager.actionError != nil { showWindow("mounted-volumes") }
        }
    }

    private func eject(_ volume: ListedVolume?) {
        Task {
            guard !controlsBusy else { return }
            await manager.eject(volume)
            if manager.error != nil { showWindow("mounted-volumes") }
        }
    }

    private func showWindow(_ id: String) {
        openWindow(id: id)
        NSApp.activate(ignoringOtherApps: true)
    }
}

// MenuBarExtra retains its panel between visits. Refresh when the actual panel becomes visible.
private struct MenuPanelObserver: NSViewRepresentable {
    let onCreate: @MainActor (NSView) -> Void
    let onShow: @MainActor (NSWindow) async -> Void

    final class ObserverView: NSView {
        var onShow: (@MainActor (NSWindow) async -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            NotificationCenter.default.removeObserver(self, name: NSWindow.didChangeOcclusionStateNotification, object: nil)
            guard let window else { return }
            NotificationCenter.default.addObserver(self, selector: #selector(visibilityChanged),
                                                   name: NSWindow.didChangeOcclusionStateNotification, object: window)
            visibilityChanged()
        }

        @objc private func visibilityChanged() {
            guard let window, window.occlusionState.contains(.visible) else { return }
            Task { await onShow?(window) }
        }
    }

    func makeNSView(context: Context) -> ObserverView {
        let view = ObserverView()
        onCreate(view)
        view.onShow = onShow
        return view
    }

    func updateNSView(_ view: ObserverView, context: Context) { view.onShow = onShow }
}
