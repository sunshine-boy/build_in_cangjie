// JcaNonceGenerator.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaNonceGenerator
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::prng::SP800SecureRandom
use bouncycastle::crypto::prng::SP800SecureRandomBuilder
use bouncycastle::tls::crypto::TlsNonceGenerator
use std::security

class JcaNonceGenerator {

    public func generateNonce(size: Int64): Array<Int8> {
    let nonce: Array<Int8> = Array<Int8>(size)
    random.nextBytes(nonce)
    return nonce
    }

}