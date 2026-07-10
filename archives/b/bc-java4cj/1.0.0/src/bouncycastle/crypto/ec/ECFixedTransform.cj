// ECFixedTransform.cj — 自动翻译
// 源: org.bouncycastle.crypto.ec.ECFixedTransform
// 模块: bouncycastle::crypto::ec

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use std::math

class ECFixedTransform {

    public func init(param: CipherParameters) {
    if (!(param instanceof ECPublicKeyParameters))        {
            throw new IllegalArgumentException("ECPublicKeyParameters are required for fixed transform.") {
    }
    this.key = (ECPublicKeyParameters)param
    }

    public func transform(cipherText: ECPair): ECPair {
    if (key == null)        {
            throw new IllegalStateException("ECFixedTransform not initialised") {
    }
    let ec: ECDomainParameters = key.getParameters()
    let n: BigInt = ec.getN()
    let basePointMultiplier: ECMultiplier = createBasePointMultiplier()
    let k: BigInt = this.k.mod(n)
    ECPoint[] gamma_phi = new ECPoint[]{
            basePointMultiplier * ec.getG(, k).add(ECAlgorithms.cleanPoint(ec.getCurve(), cipherText.getX())),
            key.getQ().multiply(k).add(ECAlgorithms.cleanPoint(ec.getCurve(), cipherText.getY()))
        }
    ec.getCurve().normalizeAll(gamma_phi)
    return ECPair(gamma_phi[0], gamma_phi[1])
    }

    public func getTransformValue(): BigInt {
    return k
    }

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

}