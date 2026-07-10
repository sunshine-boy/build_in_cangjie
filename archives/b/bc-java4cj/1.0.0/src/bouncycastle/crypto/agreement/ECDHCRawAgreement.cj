// ECDHCRawAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ECDHCRawAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters

class ECDHCRawAgreement {

    public func init(parameters: CipherParameters) {
    this.privateKey = (ECPrivateKeyParameters)parameters
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECCDH", this.privateKey))
    }

    public func getAgreementSize(): Int64 {
    return privateKey.getParameters().getCurve().getFieldElementEncodingLength()
    }

    public func calculateAgreement(publicKey: CipherParameters, buf: Array<Int8>, off: Int64) {
    ECDHCBasicAgreement.calculateAgreementFieldElement(privateKey, (ECPublicKeyParameters)publicKey)            .encodeTo(buf, off)
    }

}