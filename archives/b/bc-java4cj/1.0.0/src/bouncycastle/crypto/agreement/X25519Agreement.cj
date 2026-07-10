// X25519Agreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.X25519Agreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters

class X25519Agreement {

    public func init(parameters: CipherParameters) {
    this.privateKey = (X25519PrivateKeyParameters)parameters
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("X25519", this.privateKey))
    }

    public func getAgreementSize(): Int64 {
    return X25519PrivateKeyParameters.SECRET_SIZE
    }

    public func calculateAgreement(publicKey: CipherParameters, buf: Array<Int8>, off: Int64) {
    privateKey.generateSecret((X25519PublicKeyParameters)publicKey, buf, off)
    }

}