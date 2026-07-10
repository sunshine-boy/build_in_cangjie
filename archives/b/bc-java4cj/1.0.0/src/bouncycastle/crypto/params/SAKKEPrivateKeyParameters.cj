// SAKKEPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.SAKKEPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::math::ec::ECPoint
use bouncycastle::util::BigIntegers
use std::math
use std::security

class generates {

    public func scalar(secret: master): key {
    super(true)
    this.z = z
    this.publicParams = publicParams
    let computed_Z: ECPoint = publicParams.getPoint().multiply(z).normalize()
    if (!computed_Z == publicParams.getZ())        {
            throw new IllegalStateException("public key and private key of SAKKE do not match") {
    }
    }

    public func getPublicParams(): SAKKEPublicKeyParameters {
    return publicParams
    }

    public func getMasterSecret(): BigInt {
    return z
    }

}