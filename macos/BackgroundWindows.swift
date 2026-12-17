@MainActor
struct BackgroundWindows<ID: Hashable> {
    private var openWindows = Set<ID>()
    private var documentsHidden = false
    var menuIsVisible: () -> Bool = { false }

    var inBackground: Bool { documentsHidden && !menuIsVisible() }

    mutating func opened(_ id: ID) {
        openWindows.insert(id)
        documentsHidden = false
    }

    mutating func closed(_ id: ID) {
        if openWindows.remove(id) != nil && openWindows.isEmpty { documentsHidden = true }
    }

    mutating func hideFromMenu() { documentsHidden = true }
}
