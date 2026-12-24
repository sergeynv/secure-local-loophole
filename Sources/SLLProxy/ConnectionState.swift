// What one connection's handlers share: its addresses, its log, and who the client turned out to be. Copied from
// smgw's SMGProxy/ConnectionState.swift.
//
// Created by the child-channel initializer and only ever touched on the channel's event loop.

import NIOCore

final class ConnectionState {
    let remoteAddress: SocketAddress?
    let localAddress: SocketAddress?
    /// The source as the caps count it: the remote IP, or "?" when unknown.
    let remoteHost: String
    let log: ConnectionLog

    /// The connection's handle in the registry, while it's open.
    var registryID: ConnectionRegistry.ID?
    /// Set once the TLS handshake completes. Nil on plain http.
    var identity: ClientIdentity?
    /// Why the verification callback refused the certificate, for the handshake-failed log line.
    var rejection: String?

    init(channel: any Channel, sink: any ProxyLogSink, service: String) {
        remoteAddress = channel.remoteAddress
        localAddress = channel.localAddress
        remoteHost = channel.remoteAddress?.ipAddress ?? "?"
        log = ConnectionLog(
            sink: sink, peer: remoteAddress?.logText ?? "?", local: localAddress?.logText ?? "?", service: service)
    }
}
