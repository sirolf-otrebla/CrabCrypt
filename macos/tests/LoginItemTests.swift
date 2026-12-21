import AppKit
import ServiceManagement

@MainActor
private final class TestService: LoginItemService {
    var status = SMAppService.Status.notRegistered
    var fail = false

    func register() throws {
        if fail { throw CocoaError(.userCancelled) }
        status = .enabled
    }

    func unregister() throws {
        if fail { throw CocoaError(.userCancelled) }
        status = .notRegistered
    }
}

@main
struct LoginItemTests {
    @MainActor static func main() {
        let service = TestService()
        var item = LoginItem(service: service)
        precondition(!item.registered)
        service.fail = true
        item.registered = true
        precondition(!item.registered && item.errorMessage != nil)
        service.fail = false
        item.registered = true
        precondition(item.registered && item.errorMessage == nil)
        service.status = .requiresApproval
        item.refreshStatus()
        precondition(item.registered && item.status == .requiresApproval)
        service.fail = true
        item.registered = false
        precondition(item.registered && item.errorMessage != nil)
        service.fail = false
        item.registered = false
        precondition(!item.registered && item.errorMessage == nil)

        precondition(!LoginItem.isLoginLaunch(event: nil))
        for id in [kAEOpenApplication, kAEReopenApplication, kAEOpenDocuments] {
            let event = NSAppleEventDescriptor(eventClass: kCoreEventClass, eventID: id,
                                               targetDescriptor: nil, returnID: AEReturnID(kAutoGenerateReturnID),
                                               transactionID: AETransactionID(kAnyTransactionID))
            precondition(!LoginItem.isLoginLaunch(event: event))
            event.setParam(NSAppleEventDescriptor(enumCode: keyAELaunchedAsServiceItem), forKeyword: keyAEPropData)
            precondition(!LoginItem.isLoginLaunch(event: event))
            event.setParam(NSAppleEventDescriptor(enumCode: keyAELaunchedAsLogInItem), forKeyword: keyAEPropData)
            precondition(LoginItem.isLoginLaunch(event: event) == (id == kAEOpenApplication))
        }
        print("Login registration, approval, failures and launch events passed.")
    }
}
