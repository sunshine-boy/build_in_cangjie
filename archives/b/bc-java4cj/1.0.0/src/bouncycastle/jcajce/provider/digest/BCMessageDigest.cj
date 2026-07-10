// BCMessageDigest.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.BCMessageDigest
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::crypto::Digest
use std::security

class BCMessageDigest {

    public func engineReset() {
    digest.reset()
    }

    public func engineUpdate(input: Int8) {
    digest.update(input)
    }

    public func engineGetDigestLength(): Int64 {
    return digestSize
    }

    public func engineDigest(): Array<Int8> {
    let digestBytes: Array<Int8> = Array<Int8>(digestSize)
    digest.doFinal(digestBytes, 0)
    return digestBytes
    }

}