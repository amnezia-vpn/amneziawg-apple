// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation

public final class TunnelConfiguration {
    public var name: String?
    public var interface: InterfaceConfiguration
    public var peers: [PeerConfiguration]

    public init(name: String?, interface: InterfaceConfiguration, peers: [PeerConfiguration]) {
        self.interface = interface
        self.peers = peers
        self.name = name

        if !hasUniquePeerKeys {
            fatalError("Two or more peers cannot have the same public key")
        }
    }

    init(copying configuration: TunnelConfiguration) {
        name = configuration.name
        interface = configuration.interface
        peers = configuration.peers
    }

    var hasUniquePeerKeys: Bool {
        Set(peers.map(\.publicKey)).count == peers.count
    }
}

extension TunnelConfiguration: Equatable {
    public static func == (lhs: TunnelConfiguration, rhs: TunnelConfiguration) -> Bool {
        return lhs.name == rhs.name &&
            lhs.interface == rhs.interface &&
            Set(lhs.peers) == Set(rhs.peers)
    }
}
