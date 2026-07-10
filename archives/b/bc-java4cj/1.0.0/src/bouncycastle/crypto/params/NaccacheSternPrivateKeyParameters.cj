// NaccacheSternPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.NaccacheSternPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use std::collection
use std::math

class NaccacheSternPrivateKeyParameters {

    public func phi(): modulus {
    super(true, g, n, lowerSigmaBound)
    this.smallPrimes = smallPrimes
    this.phi_n = phi_n
    }

    public func getPhi_n(): BigInt {
    return phi_n
    }

    public func getSmallPrimes(): Vector {
    return smallPrimes
    }

}