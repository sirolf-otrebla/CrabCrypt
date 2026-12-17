struct BackgroundWindows<ID: Hashable> {
    private var openWindows = Set<ID>()
    private(set) var inBackground = false

    mutating func opened(_ id: ID) {
        openWindows.insert(id)
        inBackground = false
    }

    mutating func closed(_ id: ID) {
        if openWindows.remove(id) != nil && openWindows.isEmpty { inBackground = true }
    }

    mutating func hideFromMenu() { inBackground = true }
}
