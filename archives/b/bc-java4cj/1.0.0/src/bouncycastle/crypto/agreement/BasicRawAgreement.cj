// BasicRawAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.BasicRawAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::BasicAgreement
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::RawAgreement
use bouncycastle::util::BigIntegers
use std::math

class BasicRawAgreement {

    public func init(parameters: CipherParameters) {
    basicAgreement.init(parameters)
    }

    public func getAgreementSize(): Int64 {
    return basicAgreement.getFieldSize()
    }

    public func calculateAgreement(publicKey: CipherParameters, buf: Array<Int8>, off: Int64) {
    let z: BigInt = basicAgreement.calculateAgreement(publicKey)
    BigIntegers.asUnsignedByteArray(z, buf, off, getAgreementSize())
    }

}