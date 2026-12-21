import SwiftUI

enum HelpTopic: String, CaseIterable, Identifiable {
    case gettingStarted = "Getting Started"
    case creation = "Create a Volume"
    case hiddenVolumes = "Hidden Volumes"
    case headers = "Volume Headers"
    case questions = "Frequently Asked Questions"
    case troubleshooting = "Troubleshooting"
    case compatibility = "VeraCrypt Compatibility"
    case releaseNotes = "CrabCrypt Release Notes"

    var id: Self { self }

    fileprivate var sections: [(heading: LocalizedStringKey, text: LocalizedStringKey)] {
        switch self {
        case .gettingStarted:
            [
                ("Choose a volume", "Drop a VeraCrypt container onto the window, use **Choose File…**, or use **Choose Disk…** for an external drive or partition."),
                ("Unlock it", "Supply the volume’s current credentials. Add keyfiles or a custom PIM under **Unlock options**. Choose **Read Only** to retrieve files or **Read & Write** to make changes. Select the unlock button, labeled **Unlock and Mount** or **Unlock and Open in Finder**."),
                ("Work with files", "Choose **Open in Finder** to browse the mounted disk in a Finder window. On a writable disk, choose **Copy Files…** to copy selected files into its root folder."),
                ("Mount a favorite on connection", "In **Favorites → Manage Favorites…**, edit a drive or partition and select **Mount when this drive is connected**. This option requires a persistent media ID. Keep CrabCrypt running so it can ask you to unlock the volume when you connect the drive."),
                ("Keep the menu bar available", "In **Settings → Background**, turn on **Keep CrabCrypt in the menu bar**. To wait for favorite drives even when no volumes are mounted, turn off **Quit in the background when no volumes are mounted**."),
                ("Open favorites at login", "Turn on **Launch CrabCrypt at login** in **Settings → Background**. In **Manage Favorites**, edit each volume you want to open and select **Mount at login**. CrabCrypt asks you to unlock it if needed."),
                ("Use global shortcuts", "In **Settings → Shortcuts**, choose a key combination to mount all favorites, eject all volumes or wipe cached passwords while another app is active. No shortcuts are assigned until you choose them."),
                ("Eject automatically", "In **Settings → Background**, choose when to eject volumes. You can set an inactivity timer or eject when your Mac sleeps or locks. Eject on screen lock is off by default. Turn off **Force automatic eject if files are open** to leave busy volumes mounted."),
                ("Finish", "Close any files on the volume, then choose **Eject Volume**. To manage several mounts, choose **Volumes → Mounted Volumes…**.")
            ]
        case .creation:
            [
                ("Create a container file", "Open **Tools → Volume Creation Wizard…** and choose **Create Container File…**. Enter a destination or use **Browse…**, then choose **Continue**. Set the size, choose the filesystem, enter and confirm the password, and select **Create Container**."),
                ("Use an existing filename", "If the file already exists, **Review Erase…** shows the target before you confirm. **Erase and Create** overwrites the existing contents, including through other hard links."),
                ("Encrypt a disk or partition", "Choose **Create Encrypted Disk…** and select the target. Check the name, size, and device path before confirming **Erase and Create**. Erasing a whole disk replaces all of its partitions."),
                ("Start using the volume", "After creation, choose **Unlock Volume…**. Use **Read & Write** to add files.")
            ]
        case .hiddenVolumes:
            [
                ("Create an outer and hidden volume together", "When creating a container or encrypted disk, select **Create a hidden volume inside this volume**. After formatting, choose **Open Outer Volume…** and add files you want visible with the outer credentials. Choose **Eject and Continue…** to check space for the hidden volume."),
                ("Use an existing outer volume", "Choose **File → Create Hidden Volume…**, select the dismounted outer volume, and supply its credentials. Check the available space."),
                ("Set up the hidden volume", "Set the hidden size, filesystem and separate credentials. Select **Review Creation…**, then **Create Hidden Volume**. Creating a hidden volume replaces any hidden volume already present."),
                ("Open the hidden volume", "Select the same container or disk and supply the hidden volume’s credentials."),
                ("Preserve hidden data when editing the outer volume", "If you need to make changes, select **Read & Write**, enable **Protect a hidden volume inside this outer volume**, and supply the hidden volume’s credentials. CrabCrypt blocks writes into the hidden area. If protection triggers, the outer volume rejects further writes until eject. Use **Read Only** to retrieve files.")
            ]
        case .headers:
            [
                ("Back up a header", "Eject the volume, then choose **Tools → Volume Header Tools… → Back Up**. Select the container or disk, choose a backup file and enter the normal or outer credentials. To back up both headers, select **Include the hidden volume header** and enter its credentials too."),
                ("Recover a damaged primary header", "Try **Use embedded backup header** in **Unlock options**. If the volume opens, eject it and choose **Restore → Embedded backup** in Volume Header Tools to repair the primary header. Legacy V1 volumes require an external backup file."),
                ("Restore from a file", "Choose **Restore → Backup file** and select a backup from this volume. Use the credentials from the time of the backup. To restore only the hidden volume header, enter the hidden credentials. Restore each volume separately if both headers need repair."),
                ("Change a password or keyfiles", "Choose **Change Credentials**, enter the current credentials and review the new ones before confirming. Reopen the volume with the new credentials, then save a new header backup.")
            ]
        case .questions:
            [
                ("Do I need VeraCrypt installed?", "CrabCrypt mounts supported VeraCrypt volumes on macOS using its bundled helper."),
                ("Can I use a volume in both apps?", "A supported VeraCrypt volume uses the same password, PIM, and keyfiles in either app. Eject it in one app before opening it in the other."),
                ("How do I stop remembering paths?", "Turn off **Remember recent volumes** in **Settings → Mounting** or while choosing a target for creation. Turning it off also clears the saved list."),
                ("Does a header backup include files?", "A header backup stores the information required to unlock the volume. Back up the volume or its files separately.")
            ]
        case .troubleshooting:
            [
                ("The password is rejected", "Check the selected file or device, password, PIM, and keyfiles. Check the keyboard layout and the selected key derivation method. For an existing volume with a damaged primary header, try **Use embedded backup header**."),
                ("macOS denies disk access", "Select the drive again using **Choose Disk…**. If prompted, approve access with a Mac administrator account. If access remains blocked, check CrabCrypt’s removable storage permissions in **System Settings → Privacy & Security → Files & Folders** or **General → Storage**."),
                ("CrabCrypt cannot access a file container", "Check that the container and its keyfiles are still available and readable. A writable mount also needs write access to the container."),
                ("The volume opened read-only", "Check the access mode and read the mount message. A write-protected disk or a container you cannot write to can open read-only."),
                ("The volume is busy", "Close files and Finder windows using it, then retry **Eject Volume**. Open **Mounted Volumes** to check the status of an eject in progress.")
            ]
        case .compatibility:
            [
                ("Use existing VeraCrypt volumes", "CrabCrypt opens supported VeraCrypt file containers, external disks and partitions. The selected filesystem also needs support in macOS."),
                ("Move your settings", "Open **Settings → Mounting → Import VeraCrypt Profile…** and choose the folder containing VeraCrypt’s Configuration.xml. Select token providers and legacy disk favorites again as needed. Use **Export VeraCrypt Profile…** to save settings, default keyfile references, favorites and enabled history in VeraCrypt’s format."),
                ("Convert older formats", "If your volume uses TrueCrypt mode, RIPEMD-160, or GOST89, use the VeraCrypt conversion guide to move your files to a supported format.")
            ]
        case .releaseNotes:
            [
                ("CrabCrypt 0.6.0 for macOS", "Choose favorites to open at login, assign global shortcuts and optionally eject volumes when you lock your Mac. If a drive disconnects unexpectedly, CrabCrypt shows which volume is unavailable while it finishes ejecting."),
                ("CrabCrypt 0.5.0 for macOS", "Mount a favorite drive when you connect it, eject volumes before sleep and quit from the menu bar. If a volume is busy when you choose Quit with eject enabled, close the open files and try again. The text CLI now reports a duplicate mount before asking for a password."),
                ("CrabCrypt 0.4.0 for macOS", "Volume Header Tools explains how to restore a hidden header independently and reports when it used an embedded copy to create a backup. Recovery checks that the selected volume and backup file still match your choices."),
                ("CrabCrypt 0.3.0 for macOS", "When mounting an outer volume for writing, enable hidden volume protection and enter the hidden volume credentials. If a write would overwrite hidden data, CrabCrypt warns you and blocks that write and all further writes until you eject the volume."),
                ("CrabCrypt 0.2.0 for macOS", "Create encrypted containers or disks, read and write supported VeraCrypt volumes in Finder, and add files directly in CrabCrypt. Use the menu bar to mount favorites and manage volumes when the main window is closed."),
                ("Moving from VeraCrypt", "Import supported profile settings, keyfiles and favorites. Back up or restore headers and use the same credentials to open a compatible volume in either app.")
            ]
        }
    }

    fileprivate var links: [(title: LocalizedStringKey, url: URL)] {
        guard self == .compatibility else { return [] }
        return [
            ("VeraCrypt Documentation", VeraCryptResource.onlineHelp.url),
            ("VeraCrypt Legacy Format Conversion", URL(string: "https://veracrypt.io/en/Conversion_Guide_VeraCrypt_1.26_and_Later.html")!),
            ("VeraCrypt Volume Format Specification", URL(string: "https://veracrypt.io/en/VeraCrypt%20Volume%20Format%20Specification.html")!)
        ]
    }
}

enum VeraCryptResource: String, CaseIterable, Identifiable {
    case onlineHelp = "Online Help"
    case tutorial = "Beginner’s Tutorial"
    case website = "Website"
    case downloads = "Downloads"
    case news = "News"
    case versionHistory = "Version History"
    case donate = "Donate to VeraCrypt"
    case contact = "Contact VeraCrypt"
    case legalNotices = "Legal Notices"

    var id: Self { self }

    var url: URL {
        let page = switch self {
        case .onlineHelp: "Documentation.html"
        case .tutorial: "Beginner%27s%20Tutorial.html"
        case .website: "Home.html"
        case .downloads: "Downloads.html"
        case .news: "News.html"
        case .versionHistory: "Release%20Notes.html"
        case .donate: "Donation.html"
        case .contact: "Contact.html"
        case .legalNotices: "Legal%20Information.html"
        }
        return URL(string: "https://veracrypt.io/en/\(page)")!
    }
}

struct HelpGuide: View {
    @Binding var topic: HelpTopic?

    var body: some View {
        NavigationSplitView {
            List(HelpTopic.allCases, selection: $topic) { item in
                Text(item.rawValue).tag(item)
            }
            .accessibilityLabel("Help topics")
            .navigationSplitViewColumnWidth(min: 190, ideal: 220)
        } detail: {
            let page = topic ?? .gettingStarted
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    Text(page.rawValue)
                        .font(.largeTitle.bold())
                        .accessibilityAddTraits(.isHeader)
                    ForEach(Array(page.sections.enumerated()), id: \.offset) { _, section in
                        VStack(alignment: .leading, spacing: 5) {
                            Text(section.heading).font(.headline).accessibilityAddTraits(.isHeader)
                            Text(section.text).textSelection(.enabled)
                        }
                    }
                    ForEach(Array(page.links.enumerated()), id: \.offset) { _, link in
                        Link(link.title, destination: link.url)
                    }
                }
                .frame(maxWidth: 620, alignment: .leading)
                .padding(24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .id(page)
        }
        .frame(minWidth: 680, minHeight: 420)
    }
}
