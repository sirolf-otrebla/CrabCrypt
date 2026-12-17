import Foundation

struct VeraCryptFavoriteEntry: Equatable {
    var path: String
    var mountPoint: String
    var slot: Int?
    var readOnly: Bool
    var system: Bool
}

enum VeraCryptFavoritesXML {
    private struct InvalidNumber: LocalizedError {
        let attribute: String
        var errorDescription: String? { "Invalid \(attribute) in VeraCrypt favorites." }
    }

    private struct MissingSection: LocalizedError {
        let name: String
        var errorDescription: String? { "The VeraCrypt profile XML has no \(name) section." }
    }

    static func decode(_ bytes: Data) throws -> [VeraCryptFavoriteEntry] {
        try entries(from: volumes(in: bytes))
    }

    static func decodeProfileFavorites(_ bytes: Data) throws -> [VeraCryptFavoriteEntry] {
        try entries(from: volumes(in: bytes, section: "favorites"))
    }

    static func decodeHistory(_ bytes: Data) throws -> [String] {
        try volumes(in: bytes, section: "history").compactMap(\.stringValue)
    }

    private static func volumes(in bytes: Data, section: String? = nil) throws -> [XMLElement] {
        guard let xml = String(data: bytes, encoding: .utf8) else { throw CocoaError(.fileReadInapplicableStringEncoding) }
        // VeraCrypt stores literal filename whitespace. Protect it from XML 1.0 normalization on input.
        let volumeTagAndPath = #/<volume(?=[\s/>])((?:"[^"]*"|'[^']*'|[^<>"'])*)>([^<]*)/#.matchingSemantics(.unicodeScalar)
        let preserved = xml.replacing(volumeTagAndPath) { match in
            let attributes = String(match.1).replacing(#/"[^"]*"|'[^']*'/#.matchingSemantics(.unicodeScalar)) { quoted in
                String(quoted.0)
                    .replacingOccurrences(of: "\t", with: "&#9;")
                    .replacingOccurrences(of: "\n", with: "&#10;")
                    .replacingOccurrences(of: "\r", with: "&#13;")
            }
            let path = String(match.2).replacingOccurrences(of: "\r", with: "&#13;")
            return "<volume\(attributes)>\(path)"
        }
        let document = try XMLDocument(xmlString: preserved, options: [.nodeLoadExternalEntitiesNever, .nodePreserveWhitespace])
        if let section {
            guard let root = document.rootElement(), root.name == "VeraCrypt",
                  let container = root.elements(forName: section).first else { throw MissingSection(name: section) }
            return container.elements(forName: "volume")
        }
        return try document.nodes(forXPath: "//volume").compactMap { $0 as? XMLElement }
    }

    private static func entries(from volumes: [XMLElement]) throws -> [VeraCryptFavoriteEntry] {
        return try volumes.map { volume in
            func number(_ attribute: String) throws -> UInt32 {
                guard let value = volume.attribute(forName: attribute)?.stringValue, !value.isEmpty else { return 0 }
                guard let number = UInt32(value.trimmingCharacters(in: .whitespacesAndNewlines)) else {
                    throw InvalidNumber(attribute: attribute)
                }
                return number
            }

            let slot = try number("slotnumber")
            return try VeraCryptFavoriteEntry(path: volume.stringValue ?? "",
                                              mountPoint: volume.attribute(forName: "mountpoint")?.stringValue ?? "",
                                              slot: slot == 0 ? nil : Int(slot),
                                              readOnly: number("readonly") != 0, system: number("system") != 0)
        }
    }

    static func encode(_ entries: [VeraCryptFavoriteEntry]) throws -> Data {
        let favorites = XMLElement(name: "favorites")
        for entry in entries {
            guard let slot = UInt32(exactly: entry.slot ?? 0) else { throw InvalidNumber(attribute: "slotnumber") }
            let volume = XMLElement(name: "volume", stringValue: entry.path)
            for (name, value) in [("mountpoint", entry.mountPoint), ("readonly", entry.readOnly ? "1" : "0"),
                                  ("slotnumber", String(slot)), ("system", entry.system ? "1" : "0")] {
                volume.addAttribute(XMLNode.attribute(withName: name, stringValue: value) as! XMLNode)
            }
            favorites.addChild(volume)
        }
        return encodeDocument(favorites)
    }

    static func encodeDocument(_ section: XMLElement) -> Data {
        let root = XMLElement(name: "VeraCrypt")
        root.addChild(section)
        let document = XMLDocument(rootElement: root)
        document.version = "1.0"
        document.characterEncoding = "utf-8"
        return document.xmlData(options: [.nodePrettyPrint, .nodeUseDoubleQuotes, .nodeCompactEmptyElement])
    }
}
