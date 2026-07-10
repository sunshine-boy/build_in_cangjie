// BCExtendedSSLSession.cj — 自动翻译
// 源: org.bouncycastle.jsse.BCExtendedSSLSession
// 模块: bouncycastle::jsse

use javax::crypto::SecretKey
use javax::net::ssl::SSLKeyException
use javax::net::ssl::SSLSession
use std::collection

class BCExtendedSSLSession {

    public func exportKeyingMaterialData(label: String, context: Array<Int8>, length: Int64): Array<Int8> {
    throw Error()
    }

    public func exportKeyingMaterialKey(keyAlg: String, label: String, context: Array<Int8>, length: Int64): SecretKey {
    throw Error()
    }

    public func getLocalSupportedSignatureAlgorithmsBC(): Array<String> {
    return getLocalSupportedSignatureAlgorithms()
    }

    public func getPeerSupportedSignatureAlgorithmsBC(): Array<String> {
    return getPeerSupportedSignatureAlgorithms()
    }

    public func getRequestedServerNames(): BCSNIServerName {
    throw Error()
    }

    public func getStatusResponses(): Array<Int8> {
    return Collections.emptyList()
    }

}