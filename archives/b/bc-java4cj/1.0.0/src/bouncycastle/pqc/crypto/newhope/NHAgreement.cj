// NHAgreement.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.newhope.NHAgreement
// 模块: bouncycastle::pqc::crypto::newhope

use bouncycastle::crypto::CipherParameters

class NHAgreement {

    public func init(param: CipherParameters) {
    privKey = (NHPrivateKeyParameters)param
    }

    public func calculateAgreement(otherPublicKey: CipherParameters): Array<Int8> {
    let pubKey: NHPublicKeyParameters = (otherPublicKey as NHPublicKeyParameters)
    let sharedValue: Array<Int8> = Array<Int8>(NewHope.AGREEMENT_SIZE)
    NewHope.sharedA(sharedValue, privKey.secData, pubKey.pubData)
    return sharedValue
    }

}