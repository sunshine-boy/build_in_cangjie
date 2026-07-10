// RSABlindSignatureParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.RSABlindSignatureParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA384Digest

class RSABlindSignatureParameters {

    public func getName(): String {
    return name
    }

    public func getSaltLength(): Int64 {
    return saltLength
    }

    public func isRandomized(): Bool {
    return randomized
    }

    public func createDigest(): Digest {
    return SHA384Digest()
    }

}