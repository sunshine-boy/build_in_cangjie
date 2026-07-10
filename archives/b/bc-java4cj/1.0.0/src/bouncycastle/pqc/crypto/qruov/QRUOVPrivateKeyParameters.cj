// QRUOVPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.qruov.QRUOVPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::qruov

use bouncycastle::util::Arrays

class QRUOVPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(sk)
    }

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(sk)
    }

}