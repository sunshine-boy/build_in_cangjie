// NTRUPlusPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruplus.NTRUPlusPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::ntruplus

use bouncycastle::util::Arrays

class NTRUPlusPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(sk)
    }

}