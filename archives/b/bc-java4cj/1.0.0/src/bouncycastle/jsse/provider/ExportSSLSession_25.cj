// ExportSSLSession_25.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ExportSSLSession_25
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCExtendedSSLSession
use javax::crypto::SecretKey
use javax::net::ssl::SSLKeyException

class ExportSSLSession_25 {

    public func exportKeyingMaterialData(label: String, context: Array<Int8>, length: Int64): Array<Int8> {
    return sslSession.exportKeyingMaterialData(label, context, length)
    }

    public func exportKeyingMaterialKey(keyAlg: String, label: String, context: Array<Int8>, length: Int64): SecretKey {
    return sslSession.exportKeyingMaterialKey(keyAlg, label, context, length)
    }

}