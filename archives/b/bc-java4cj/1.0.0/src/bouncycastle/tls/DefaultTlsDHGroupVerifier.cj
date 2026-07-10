// DefaultTlsDHGroupVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.DefaultTlsDHGroupVerifier
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::DHGroup
use bouncycastle::tls::crypto::DHStandardGroups
use std::collection
use std::math

class DefaultTlsDHGroupVerifier {

    static public func addDefaultGroup(dhGroup: DHGroup) {
    DEFAULT_GROUPS.addElement(dhGroup)
    }

    public func accept(dhGroup: DHGroup): Bool {
    return checkMinimumPrimeBits(dhGroup) && checkGroup(dhGroup)
    }

    public func getMinimumPrimeBits(): Int64 {
    return minimumPrimeBits
    }

    public func areGroupsEqual(a: DHGroup, b: DHGroup): Bool {
    return a == b || (areParametersEqual(a.getP(), b.getP()) && areParametersEqual(a.getG(), b.getG()))
    }

    public func areParametersEqual(a: BigInt, b: BigInt): Bool {
    return a == b || a == b
    }

    public func checkGroup(dhGroup: DHGroup): Bool {
    for (i in 0..groups.size) {
        if (areGroupsEqual(dhGroup, (DHGroup)groups.elementAt(i))) {
            return true
        }
    }
    return false
    }

    public func checkMinimumPrimeBits(dhGroup: DHGroup): Bool {
    return dhGroup.getP().bitLength() >= getMinimumPrimeBits()
    }

}