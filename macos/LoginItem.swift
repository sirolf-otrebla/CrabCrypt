import AppKit
import ServiceManagement

@MainActor
protocol LoginItemService {
    var status: SMAppService.Status { get }
    func register() throws
    func unregister() throws
}

extension SMAppService: LoginItemService {}

@MainActor
struct LoginItem {
    private let service: any LoginItemService
    private(set) var status: SMAppService.Status
    private(set) var errorMessage: String?

    init(service: any LoginItemService = SMAppService.mainApp) {
        self.service = service
        status = service.status
    }

    var registered: Bool {
        get { status == .enabled || status == .requiresApproval }
        set {
            do {
                if newValue { try service.register() }
                else { try service.unregister() }
                errorMessage = nil
            } catch {
                errorMessage = error.localizedDescription
            }
            refreshStatus()
        }
    }

    static func isLoginLaunch(event: NSAppleEventDescriptor?) -> Bool {
        event?.eventID == kAEOpenApplication &&
        event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
    }

    mutating func refreshStatus() {
        status = service.status
    }
}
