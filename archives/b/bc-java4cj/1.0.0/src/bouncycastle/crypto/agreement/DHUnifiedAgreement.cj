// DHUnifiedAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.DHUnifiedAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::DHUPrivateParameters
use bouncycastle::crypto::params::DHUPublicParameters
use bouncycastle::util::BigIntegers
use std::math

class DHUnifiedAgreement {

    public func init(key: CipherParameters) {
    this.privParams = (DHUPrivateParameters)key
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("DHU", this.privParams.getStaticPrivateKey()))
    }

    public func getFieldSize(): Int64 {
    return (privParams.getStaticPrivateKey().getParameters().getP().bitLength() + 7) / 8
    }

    public func calculateAgreement(pubKey: CipherParameters): Array<Int8> {
    let pubParams: DHUPublicParameters = (pubKey as DHUPublicParameters)
    let sAgree: DHBasicAgreement = DHBasicAgreement()
    let eAgree: DHBasicAgreement = DHBasicAgreement()
    sAgree.init(privParams.getStaticPrivateKey())
    let sComp: BigInt = sAgree.calculateAgreement(pubParams.getStaticPublicKey())
    eAgree.init(privParams.getEphemeralPrivateKey())
    let eComp: BigInt = eAgree.calculateAgreement(pubParams.getEphemeralPublicKey())
    let fieldSize: Int64 = getFieldSize()
    let result: Array<Int8> = Array<Int8>(fieldSize * 2)
    BigIntegers.asUnsignedByteArray(eComp, result, 0, fieldSize)
    BigIntegers.asUnsignedByteArray(sComp, result, fieldSize, fieldSize)
    return result
    }

}