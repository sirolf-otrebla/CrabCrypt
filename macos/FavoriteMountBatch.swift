import Combine
import Foundation

struct FavoriteLaunchRequest {
    enum Action: String, CaseIterable {
        case favorites = "favorite-request-"
        case devicesAndFavorites = "device-favorite-request-"
    }

    let action: Action
    let preset: MountPreset

    static var registry: URL? { NativeMountLaunchTicket.registry }

    static func consumeTicket(_ url: URL, registry: URL? = Self.registry) -> Self? {
        let endpoint = "crabcrypt://auto-mount-favorites/"
        let address = url.absoluteString
        guard address.hasPrefix(endpoint) else { return nil }
        let name = address.dropFirst(endpoint.count).prefix { $0 != "?" }
        guard let action = Action.allCases.first(where: { name.hasPrefix($0.rawValue) }) else { return nil }
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.fragment == nil, var preset = MountPreset(components: components),
              let credentials = NativeMountLaunchTicket.consumeTicket(name, prefix: action.rawValue,
                                                                      query: components.percentEncodedQuery, carriesPims: preset.carriesPims,
                                                                      carriesPasswords: preset.carriesPasswords, registry: registry) else { return nil }
        preset.applyPrivateCredentials(credentials)
        return Self(action: action, preset: preset)
    }
}

@MainActor
final class FavoriteMountBatch: ObservableObject {
    @Published private(set) var running = false
    @Published private(set) var promptID: UUID?
    private let preferences: MountPreferences
    private var task: Task<Void, Never>?
    private var current: MountSession?
    private var observation: AnyCancellable?
    private var promptReply: CheckedContinuation<Bool, Never>?
    private var mountedWithoutPrompt = false

    init(preferences: MountPreferences = .shared) {
        self.preferences = preferences
    }

    func start(_ favorites: [FavoriteVolume], loginStore: FavoritesStore? = nil,
               tokenSessions: MountTokenSessions? = nil,
               closeTokenSessions: Bool? = nil,
               snapshot: @escaping () async throws -> [ListedVolume],
               mount: @escaping (FavoriteVolume) async throws -> Bool,
               report: @escaping ([String]) -> Void) {
        guard !running && !favorites.isEmpty else { return }
        mountedWithoutPrompt = false
        running = true
        task = Task {
            var errors: [String] = []
            defer {
                if mountedWithoutPrompt && (closeTokenSessions ?? preferences.closeTokenSessionsAfterMount) {
                    tokenSessions?.expireSessionsAfterMount()
                }
                running = false
                task = nil
                if !errors.isEmpty { report(errors) }
            }
            for request in favorites {
                let mounted: [ListedVolume]
                let favorite: FavoriteVolume
                do {
                    try Task.checkCancellation()
                    mounted = try await snapshot()
                    try Task.checkCancellation()
                    // A previous unlock prompt may have stayed open while the user edited favorites.
                    if let loginStore {
                        try loginStore.reload()
                        guard let current = loginStore.loginFavorites.first(where: {
                            $0.id == request.id && $0.source.sameVolume(as: request.source)
                        }) else { continue }
                        favorite = current
                    } else {
                        favorite = request
                    }
                } catch is CancellationError {
                    return
                } catch {
                    if !Task.isCancelled { errors.append(error.localizedDescription) }
                    return
                }
                if let existing = favorite.mounted(in: mounted) {
                    if !favorite.matchesLocation(of: existing) {
                        errors.append("\(favorite.source.label) is already mounted in another location.")
                    }
                    continue
                }
                do {
                    guard try await mount(favorite) else { return }
                } catch {
                    if !Task.isCancelled { errors.append("\(favorite.source.label): \(error.localizedDescription)") }
                }
            }
        }
    }

    func attemptMount(in session: MountSession, launch: () -> Void) async -> Bool {
        guard !Task.isCancelled else { return false }
        current = session
        defer { current = nil }
        launch()
        await waitForAttempt(in: session)
        let mounted = session.phase == .mounted
        if mounted { mountedWithoutPrompt = true }
        return mounted
    }

    func requestUnlock(id: UUID, session: MountSession, show: () -> Void) async -> Bool {
        guard !Task.isCancelled else { return false }
        current = session
        defer { current = nil }
        let mounted = await withCheckedContinuation { reply in
            promptReply = reply
            promptID = id
            observation = session.$phase.first { $0 == .mounted || ($0 == .idle && session.tokenPINCancelled) }
                .sink { [weak self] phase in self?.finishPrompt(phase == .mounted) }
            show()
        }
        if !mounted { await waitForAttempt(in: session) }
        return mounted
    }

    func cancelPrompt(_ id: UUID) {
        if promptID == id { cancel() }
    }

    func cancel() {
        task?.cancel()
        if let current, current.phase == .unlocking || current.phase == .attaching { current.unmount() }
        finishPrompt(false)
    }

    func cancelAndWait() async {
        let pending = task
        cancel()
        await pending?.value
    }

    func waitForBatch() async {
        while let active = task { await active.value }
    }

    private func waitForAttempt(in session: MountSession) async {
        if session.phase == .idle || session.phase == .mounted { return }
        await withCheckedContinuation { reply in
            observation = session.$phase.first { $0 == .idle || $0 == .mounted }.sink { _ in reply.resume() }
        }
        observation = nil
    }

    private func finishPrompt(_ mounted: Bool) {
        guard let reply = promptReply else { return }
        promptReply = nil
        promptID = nil
        observation = nil
        reply.resume(returning: mounted)
    }
}
