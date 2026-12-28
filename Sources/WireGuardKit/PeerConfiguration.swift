// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation

/// Opaque relay path data, represented as hexadecimal byte pairs in both config formats.
public struct RelayPath: Hashable {
    public static let maxBytes = 64
    public let hex: String

    public init?(hex: String) {
        guard hex.utf8.count <= Self.maxBytes * 2, hex.utf8.count.isMultiple(of: 2),
              hex.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        self.hex = hex.lowercased()
    }
}

public struct PeerConfiguration {
    public var publicKey: PublicKey
    public var preSharedKey: PreSharedKey?
    // The backend clears each field independently and omits cleared values in UAPI GET.
    public var relayKey: RelayKey? {
        didSet {
            if relayKey == RelayKey.zero { relayKey = nil }
        }
    }
    public var relayPath: RelayPath? {
        didSet {
            if relayPath?.hex.isEmpty == true { relayPath = nil }
        }
    }
    public var allowedIPs = [IPAddressRange]()
    public var excludeIPs = [IPAddressRange]()
    public var endpoint: Endpoint?
    /// A single value ("22") or a range ("22-30"), per AmneziaWG 3+ `PersistentKeepalive`.
    public var persistentKeepAlive: String?
    public var rxBytes: UInt64?
    public var txBytes: UInt64?
    public var lastHandshakeTime: Date?

    public init(publicKey: PublicKey) {
        self.publicKey = publicKey
    }
}

extension PeerConfiguration: Equatable {
    public static func == (lhs: PeerConfiguration, rhs: PeerConfiguration) -> Bool {
        return lhs.publicKey == rhs.publicKey &&
            lhs.preSharedKey == rhs.preSharedKey &&
            lhs.relayKey == rhs.relayKey &&
            lhs.relayPath == rhs.relayPath &&
            Set(lhs.allowedIPs) == Set(rhs.allowedIPs) &&
            lhs.endpoint == rhs.endpoint &&
            lhs.persistentKeepAlive == rhs.persistentKeepAlive
    }
}

extension PeerConfiguration: Hashable {
    public func hash(into hasher: inout Hasher) {
        hasher.combine(publicKey)
        hasher.combine(preSharedKey)
        hasher.combine(relayKey)
        hasher.combine(relayPath)
        hasher.combine(Set(allowedIPs))
        hasher.combine(endpoint)
        hasher.combine(persistentKeepAlive)

    }
}
