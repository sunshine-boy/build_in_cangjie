// SPHINCSPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sphincs.SPHINCSPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::sphincs

use bouncycastle::util::Arrays

class SPHINCSPublicKeyParameters {

    public func getKeyData(): Array<Int8> {
    return Arrays.clone(keyData)
    }

}