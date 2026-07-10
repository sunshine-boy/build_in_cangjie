// ECDHBasicAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ECDHBasicAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::BasicAgreement
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use std::math

class ECDHBasicAgreement {

    public func init(key: CipherParameters) {
    this.key = (ECPrivateKeyParameters)key
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECDH", this.key))
    }

    public func getFieldSize(): Int64 {
    return key.getParameters().getCurve().getFieldElementEncodingLength()
    }

    public func calculateAgreement(pubKey: CipherParameters): BigInt {
    return calculateAgreementFieldElement(key, (ECPublicKeyParameters)pubKey).toBigInteger()
    }

}