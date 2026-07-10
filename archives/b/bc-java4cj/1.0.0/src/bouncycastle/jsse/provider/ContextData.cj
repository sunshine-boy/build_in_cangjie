// ContextData.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ContextData
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCX509ExtendedKeyManager
use bouncycastle::jsse::BCX509ExtendedTrustManager
use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::jsse::java::security::BCCryptoPrimitive
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCrypto
use std::collection

class ContextData {

    public func compare(o1: ProtocolVersion, o2: ProtocolVersion): Int64 {
    return (if(o1.isLaterVersionOf(o2)) { -1 } else { (if(o2.isLaterVersionOf(o1)) { 1 } else { 0 }) })
    }

    public func implGetDefaultCipherSuites(isClient: Bool): Array<String> {
    return (if(isClient) { defaultCipherSuitesClient } else { defaultCipherSuitesServer })
    }

    public func implGetDefaultProtocols(isClient: Bool): Array<String> {
    return (if(isClient) { defaultProtocolsClient } else { defaultProtocolsServer })
    }

}