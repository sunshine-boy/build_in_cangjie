// X448Agreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.X448Agreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters

class X448Agreement {

    public func init(parameters: CipherParameters) {
    this.privateKey = (X448PrivateKeyParameters)parameters
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("X448", this.privateKey))
    }

    public func getAgreementSize(): Int64 {
    return X448PrivateKeyParameters.SECRET_SIZE
    }

    public func calculateAgreement(publicKey: CipherParameters, buf: Array<Int8>, off: Int64) {
    privateKey.generateSecret((X448PublicKeyParameters)publicKey, buf, off)
    }

}