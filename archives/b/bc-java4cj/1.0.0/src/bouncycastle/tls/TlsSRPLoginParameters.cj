// TlsSRPLoginParameters.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsSRPLoginParameters
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsSRPConfig
use bouncycastle::util::Arrays
use std::math

class TlsSRPLoginParameters {

    public func getConfig(): TlsSRPConfig {
    return srpConfig
    }

    public func getIdentity(): Array<Int8> {
    return identity
    }

    public func getSalt(): Array<Int8> {
    return salt
    }

    public func getVerifier(): BigInt {
    return verifier
    }

}