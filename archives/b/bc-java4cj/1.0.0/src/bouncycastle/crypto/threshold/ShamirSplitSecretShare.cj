// ShamirSplitSecretShare.cj — 自动翻译
// 源: org.bouncycastle.crypto.threshold.ShamirSplitSecretShare
// 模块: bouncycastle::crypto::threshold

use bouncycastle::util::Arrays
use std::io

class ShamirSplitSecretShare {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(secretShare)
    }

}