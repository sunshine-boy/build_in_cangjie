// ECElGamalDecryptor.cj — 自动翻译
// 源: org.bouncycastle.crypto.ec.ECElGamalDecryptor
// 模块: bouncycastle::crypto::ec

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint

class ECElGamalDecryptor {

    public func init(param: CipherParameters) {
    if (!(param instanceof ECPrivateKeyParameters))        {
            throw new IllegalArgumentException("ECPrivateKeyParameters are required for decryption.") {
    }
    this.key = (ECPrivateKeyParameters)param
    }

    public func decrypt(pair: ECPair): ECPoint {
    if (key == null)        {
            throw new IllegalStateException("ECElGamalDecryptor not initialised") {
    }
    let curve: ECCurve = key.getParameters().getCurve()
    let tmp: ECPoint = ECAlgorithms.cleanPoint(curve, pair.getX()).multiply(key.getD())
    return ECAlgorithms.cleanPoint(curve, pair.getY()).subtract(tmp).normalize()
    }

}