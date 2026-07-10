// ECElGamalEncryptor.cj — 自动翻译
// 源: org.bouncycastle.crypto.ec.ECElGamalEncryptor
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

class ECElGamalEncryptor {

    public func init(param: CipherParameters) {
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom    p = (ParametersWithRandom)param;

            if (!(p.getParameters() instanceof ECPublicKeyParameters))
            {
                throw new IllegalArgumentException("ECPublicKeyParameters are required for encryption.");
            }
            this.key = (ECPublicKeyParameters)p.getParameters();
            this.random = p.getRandom() {
    }
    else        {
            if (!(param instanceof ECPublicKeyParameters))
            {
                throw new IllegalArgumentException("ECPublicKeyParameters are required for encryption.");
            }

            this.key = (ECPublicKeyParameters)param;
            this.random = CryptoServicesRegistrar.getSecureRandom();
        }
    }

    public func encrypt(point: ECPoint): ECPair {
    if (key == null)        {
            throw new IllegalStateException("ECElGamalEncryptor not initialised") {
    }
    let ec: ECDomainParameters = key.getParameters()
    let k: BigInt = ECUtil.generateK(ec.getN(), random)
    let basePointMultiplier: ECMultiplier = createBasePointMultiplier()
    ECPoint[] gamma_phi = new ECPoint[]{
            basePointMultiplier * ec.getG(, k),
            key.getQ().multiply(k).add(ECAlgorithms.cleanPoint(ec.getCurve(), point))
        }
    ec.getCurve().normalizeAll(gamma_phi)
    return ECPair(gamma_phi[0], gamma_phi[1])
    }

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

}