// ProvTlsClientProtocol.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvTlsClientProtocol
// 模块: bouncycastle::jsse::provider

use bouncycastle::tls::HandshakeMessageInput
use bouncycastle::tls::HandshakeType
use bouncycastle::tls::RenegotiationPolicy
use bouncycastle::tls::ServerHello
use bouncycastle::tls::TlsClientProtocol
use std::collection
use std::io

class ProvTlsClientProtocol {

    public func closeConnection() {
    closeable.close()
    }

    public func getRenegotiationPolicy(): Int64 {
    return (if(provAcceptRenegotiation) { RenegotiationPolicy.ACCEPT } else { RenegotiationPolicy.DENY })
    }

    public func handleHandshakeMessage(type: Int16, buf: HandshakeMessageInput) {
    if (LOG.isLoggable(Level.FINEST))        {
            int length = buf.available();
            LOG.finest(getClientID() + " inbound handshake message: " + HandshakeType.getText(type) + "[" + length + "]") {
    }
    super.handleHandshakeMessage(type, buf)
    }

    public func receiveServerHelloMessage(buf: ByteArrayInputStream): ServerHello {
    let serverHello: ServerHello = super.receiveServerHelloMessage(buf)
    if (LOG.isLoggable(Level.FINEST))        {
            String title = getClientID() + " ServerHello extensions";
            LOG.finest(JsseUtils.getExtensionsReport(title, serverHello.getExtensions())) {
    }
    return serverHello
    }

    public func sendClientHelloMessage() {
    if (LOG.isLoggable(Level.FINEST))        {
            String title = getClientID() + " ClientHello extensions";
            LOG.finest(JsseUtils.getExtensionsReport(title, clientHello.getExtensions())) {
    }
    super.sendClientHelloMessage()
    }

    public func getClientID(): String {
    return ((ProvTlsClient)tlsClient).getID()
    }

}