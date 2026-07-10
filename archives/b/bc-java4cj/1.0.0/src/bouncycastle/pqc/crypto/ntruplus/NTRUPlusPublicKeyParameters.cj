// NTRUPlusPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruplus.NTRUPlusPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::ntruplus

use bouncycastle::util::Arrays

class NTRUPlusPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(p)
    }

}