// BcTlsNonceGenerator.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsNonceGenerator
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::prng::RandomGenerator
use bouncycastle::tls::crypto::TlsNonceGenerator

class BcTlsNonceGenerator {

    public func generateNonce(size: Int64): Array<Int8> {
    let nonce: Array<Int8> = Array<Int8>(size)
    randomGenerator.nextBytes(nonce)
    return nonce
    }

}