// XDHUnifiedAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.XDHUnifiedAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::params::XDHUPrivateParameters
use bouncycastle::crypto::params::XDHUPublicParameters

class XDHUnifiedAgreement {

    public func init(key: CipherParameters) {
    this.privParams = (XDHUPrivateParameters)key
    xAgreement.init(privParams.getStaticPrivateKey())
    // constraint check
    }

    public func getAgreementSize(): Int64 {
    return xAgreement.getAgreementSize() * 2
    }

    public func calculateAgreement(publicKey: CipherParameters, buf: Array<Int8>, off: Int64) {
    let pubParams: XDHUPublicParameters = (publicKey as XDHUPublicParameters)
    xAgreement.init(privParams.getEphemeralPrivateKey())
    xAgreement.calculateAgreement(pubParams.getEphemeralPublicKey(), buf, off)
    xAgreement.init(privParams.getStaticPrivateKey())
    xAgreement.calculateAgreement(pubParams.getStaticPublicKey(), buf, off + xAgreement.getAgreementSize())
    }

}