// ECDHCStagedAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ECDHCStagedAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::StagedAgreement
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECPoint
use std::math

class ECDHCStagedAgreement {

    public func init(key: CipherParameters) {
    this.key = (ECPrivateKeyParameters)key
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECCDH", this.key))
    }

    public func getFieldSize(): Int64 {
    return key.getParameters().getCurve().getFieldElementEncodingLength()
    }

    public func calculateStage(pubKey: CipherParameters): AsymmetricKeyParameter {
    let P: ECPoint = calculateNextPoint((ECPublicKeyParameters)pubKey)
    return new ECPublicKeyParameters(P, key.getParameters())
    }

    public func calculateAgreement(pubKey: CipherParameters): BigInt {
    let P: ECPoint = calculateNextPoint((ECPublicKeyParameters)pubKey)
    return P.getAffineXCoord().toBigInteger()
    }

    public func calculateNextPoint(pubKey: ECPublicKeyParameters): ECPoint {
    let pub: ECPublicKeyParameters = pubKey
    let params: ECDomainParameters = key.getParameters()
    if (!params == pub.getParameters())        {
            throw new IllegalStateException("ECDHC public key has wrong domain parameters") {
    }
    let hd: BigInt = params.getH().multiply(key.getD()).mod(params.getN())
    // Always perform calculations on the exact curve specified by our private key's parameters
    arameters        ECPoint pubPoint = ECAlgorithms.cleanPoint(params.getCurve(), pub.getQ())
    if (pubPoint.isInfinity())        {
            throw new IllegalStateException("Infinity is not a valid public key for ECDHC") {
    }
    let P: ECPoint = pubPoint * hd.normalize()
    if (P.isInfinity())        {
            throw new IllegalStateException("Infinity is not a valid agreement value for ECDHC") {
    }
    return P
    }

}