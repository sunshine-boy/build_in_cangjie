// QRUOVPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.qruov.QRUOVPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::qruov

use bouncycastle::util::Arrays

class QRUOVPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(pk)
    }

    public func getPublicKey(): Array<Int8> {
    return Arrays.clone(pk)
    }

}