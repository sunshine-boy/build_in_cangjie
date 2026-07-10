// DefaultTlsSRPConfigVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.DefaultTlsSRPConfigVerifier
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::SRP6Group
use bouncycastle::tls::crypto::SRP6StandardGroups
use bouncycastle::tls::crypto::TlsSRPConfig
use std::collection
use std::math

class DefaultTlsSRPConfigVerifier {

    public func accept(srpConfig: TlsSRPConfig): Bool {
    for (i in 0..groups.size) {
        if (areGroupsEqual(srpConfig, (SRP6Group)groups.elementAt(i))) {
            return true
        }
    }
    return false
    }

    public func areGroupsEqual(a: TlsSRPConfig, b: SRP6Group): Bool {
    let ng: Array<BigInt> = a.getExplicitNG()
    return areParametersEqual(ng[0], b.getN()) && areParametersEqual(ng[1], b.getG())
    }

    public func areParametersEqual(a: BigInt, b: BigInt): Bool {
    return a == b || a == b
    }

}