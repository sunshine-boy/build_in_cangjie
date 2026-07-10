// ECDHCUnifiedAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ECDHCUnifiedAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ECDHUPrivateParameters
use bouncycastle::crypto::params::ECDHUPublicParameters

class ECDHCUnifiedAgreement {

    public func init(key: CipherParameters) {
    this.privParams = (ECDHUPrivateParameters)key
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECCDHU", this.privParams.getStaticPrivateKey()))
    }

    public func getFieldSize(): Int64 {
    return privParams.getStaticPrivateKey().getParameters().getCurve().getFieldElementEncodingLength()
    }

    public func calculateAgreement(pubKey: CipherParameters): Array<Int8> {
    let pubParams: ECDHUPublicParameters = (pubKey as ECDHUPublicParameters)
    let ecDHC: ECDHCRawAgreement = ECDHCRawAgreement()
    let fieldSize: Int64 = getFieldSize()
    let result: Array<Int8> = Array<Int8>(fieldSize * 2)
    ecDHC.init(privParams.getStaticPrivateKey())
    ecDHC.calculateAgreement(pubParams.getStaticPublicKey(), result, fieldSize)
    ecDHC.init(privParams.getEphemeralPrivateKey())
    ecDHC.calculateAgreement(pubParams.getEphemeralPublicKey(), result, 0)
    return result
    }

}