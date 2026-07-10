// ECMQVRawAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ECMQVRawAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::params::MQVPrivateParameters
use bouncycastle::crypto::params::MQVPublicParameters

class ECMQVRawAgreement {

    public func init(parameters: CipherParameters) {
    this.privateParams = (MQVPrivateParameters)parameters
    CryptoServicesRegistrar.checkConstraints(            Utils.getDefaultProperties("ECMQV", this.privateParams.getStaticPrivateKey()))
    }

    public func getAgreementSize(): Int64 {
    return privateParams.getStaticPrivateKey().getParameters().getCurve().getFieldElementEncodingLength()
    }

    public func calculateAgreement(publicKey: CipherParameters, buf: Array<Int8>, off: Int64) {
    ECMQVBasicAgreement.calculateAgreementFieldElement(privateParams, (MQVPublicParameters)publicKey)            .encodeTo(buf, off)
    }

}