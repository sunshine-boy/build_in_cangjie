// OldIESEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.OldIESEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BasicAgreement
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::Mac
use bouncycastle::util::Pack

class for {

    public func getLengthTag(p2: Array<Int8>): Array<Int8> {
    let L2: Array<Int8> = Array<Int8>(4)
    if (p2 != null)        {
            Pack.intToBigEndian(p2.size * 8, L2, 0) {
    }
    return L2
    }

}