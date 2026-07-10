// SignerInputStream.cj — 自动翻译
// 源: org.bouncycastle.crypto.io.SignerInputStream
// 模块: bouncycastle::crypto::io

use bouncycastle::crypto::Signer
use std::io

class SignerInputStream {

    public func read(): Int64 {
    let b: Int64 = in.read()
    if (b >= 0)        {
            signer.update((byte)b) {
    }
    return b
    }

    public func getSigner(): Signer {
    return signer
    }

}