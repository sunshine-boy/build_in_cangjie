// ECVKOAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ECVKOAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithUKM
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use std::math

class ECVKOAgreement {

    public func init(key: CipherParameters) {
    let p: ParametersWithUKM = (key as ParametersWithUKM)
    this.key = (ECPrivateKeyParameters)p.getParameters()
    this.ukm = BigInt(1, Arrays.reverse(p.getUKM()))
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECVKO", this.key))
    }

    public func getAgreementSize(): Int64 {
    return digest.getDigestSize()
    }

    public func getFieldSize(): Int64 {
    return key.getParameters().getCurve().getFieldElementEncodingLength()
    }

    public func calculateAgreement(pubKey: CipherParameters): Array<Int8> {
    let pub: ECPublicKeyParameters = (pubKey as ECPublicKeyParameters)
    let params: ECDomainParameters = key.getParameters()
    if (!params == pub.getParameters())        {
            throw new IllegalStateException("ECVKO public key has wrong domain parameters") {
    }
    let hd: BigInt = params.getH().multiply(ukm).multiply(key.getD()).mod(params.getN())
    // Always perform calculations on the exact curve specified by our private key's parameters
    arameters        ECPoint pubPoint = ECAlgorithms.cleanPoint(params.getCurve(), pub.getQ())
    if (pubPoint.isInfinity())        {
            throw new IllegalStateException("Infinity is not a valid public key for ECVKO") {
    }
    let P: ECPoint = pubPoint * hd.normalize()
    if (P.isInfinity())        {
            throw new IllegalStateException("Infinity is not a valid agreement value for ECVKO") {
    }
    let encoding: Array<Int8> = P.getEncoded(false)
    let encodingLength: Int64 = encoding.size
    let feSize: Int64 = encodingLength / 2
    Arrays.reverseInPlace(encoding, encodingLength - feSize * 2, feSize)
    Arrays.reverseInPlace(encoding, encodingLength - feSize    , feSize)
    let rv: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.update(encoding, encodingLength - feSize * 2, feSize * 2)
    digest.doFinal(rv, 0)
    return rv
    }

}