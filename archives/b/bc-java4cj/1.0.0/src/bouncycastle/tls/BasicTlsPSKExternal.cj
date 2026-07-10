// BasicTlsPSKExternal.cj — 自动翻译
// 源: org.bouncycastle.tls.BasicTlsPSKExternal
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays

class BasicTlsPSKExternal {

    public func getIdentity(): Array<Int8> {
    return identity
    }

    public func getKey(): TlsSecret {
    return key
    }

    public func getPRFAlgorithm(): Int64 {
    return prfAlgorithm
    }

}