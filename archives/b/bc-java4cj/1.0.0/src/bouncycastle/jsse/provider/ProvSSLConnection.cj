// ProvSSLConnection.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLConnection
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCSSLConnection
use bouncycastle::tls::ChannelBinding
use bouncycastle::tls::TlsContext
use std::collection

class ProvSSLConnection {

    public func exportKeyingMaterial(asciiLabel: String, context_value: Array<Int8>, length: Int64): Array<Int8> {
    return getTlsContext().exportKeyingMaterial(asciiLabel, context_value, length)
    }

    public func getApplicationProtocol(): String {
    return JsseUtils.getApplicationProtocol(getTlsContext().getSecurityParametersConnection())
    }

    public func getChannelBinding(channelBinding: String): Array<Int8> {
    if (channelBinding == "tls-exporter")        {
            return getTlsContext().exportChannelBinding(ChannelBinding.tls_exporter) {
    }
    if (channelBinding == "tls-server-end-point")        {
            return getTlsContext().exportChannelBinding(ChannelBinding.tls_server_end_point) {
    }
    if (channelBinding == "tls-unique")        {
            return getTlsContext().exportChannelBinding(ChannelBinding.tls_unique) {
    }
    throw Error()
    }

    public func getID(): String {
    return tlsPeer.getID()
    }

    public func getSession(): ProvSSLSession {
    return tlsPeer.getSession()
    }

    public func getTlsContext(): TlsContext {
    return tlsPeer.getTlsContext()
    }

}