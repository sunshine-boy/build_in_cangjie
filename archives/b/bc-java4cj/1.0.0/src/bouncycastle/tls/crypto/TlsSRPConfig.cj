// TlsSRPConfig.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.TlsSRPConfig
// 模块: bouncycastle::tls::crypto

use std::math

class TlsSRPConfig {

    public func getExplicitNG(): Array<BigInt> {
    return (explicitNG.clone() as Array<BigInt>)
    }

    public func setExplicitNG(explicitNG: Array<BigInt>) {
    this.explicitNG = (BigInteger[])explicitNG.clone()
    }

}