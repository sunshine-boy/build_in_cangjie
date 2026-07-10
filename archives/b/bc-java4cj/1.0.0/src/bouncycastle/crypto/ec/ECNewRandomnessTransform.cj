// ECNewRandomnessTransform.cj — 自动翻译
// 源: org.bouncycastle.crypto.ec.ECNewRandomnessTransform
// 模块: bouncycastle::crypto::ec

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use std::math
use std::security

class ECNewRandomnessTransform {

    public func init(param: CipherParameters) {
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom    p = (ParametersWithRandom)param;

            if (!(p.getParameters() instanceof ECPublicKeyParameters))
            {
                throw new IllegalArgumentException("ECPublicKeyParameters are required for new randomness transform.");
            }

            this.key = (ECPublicKeyParameters)p.getParameters();
            this.random = p.getRandom() {
    }
    else        {
            if (!(param instanceof ECPublicKeyParameters))
            {
                throw new IllegalArgumentException("ECPublicKeyParameters are required for new randomness transform.");
            }

            this.key = (ECPublicKeyParameters)param;
            this.random = CryptoServicesRegistrar.getSecureRandom();
        }
    }

    public func transform(cipherText: ECPair): ECPair {
    if (key == null)        {
            throw new IllegalStateException("ECNewRandomnessTransform not initialised") {
    }
    let ec: ECDomainParameters = key.getParameters()
    let n: BigInt = ec.getN()
    let basePointMultiplier: ECMultiplier = createBasePointMultiplier()
    let k: BigInt = ECUtil.generateK(n, random)
    ECPoint[] gamma_phi = new ECPoint[]{
            basePointMultiplier * ec.getG(, k).add(ECAlgorithms.cleanPoint(ec.getCurve(), cipherText.getX())),
            key.getQ().multiply(k).add(ECAlgorithms.cleanPoint(ec.getCurve(), cipherText.getY()))
        }
    ec.getCurve().normalizeAll(gamma_phi)
    lastK = k
    return ECPair(gamma_phi[0], gamma_phi[1])
    }

    public func getTransformValue(): BigInt {
    return lastK
    }

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

}