// SignerOutputStream.cj — 自动翻译
// 源: org.bouncycastle.crypto.io.SignerOutputStream
// 模块: bouncycastle::crypto::io

use bouncycastle::crypto::Signer
use std::io

class SignerOutputStream {

    public func write(b: Int64) {
    signer.update((byte)b)
    }

    public func getSigner(): Signer {
    return signer
    }

}