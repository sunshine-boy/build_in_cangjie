// BcTlsHash.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsHash
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::Digest
use bouncycastle::tls::crypto::TlsHash

class BcTlsHash {

    public func update(data: Array<Int8>, offSet: Int64, length: Int64) {
    digest.update(data, offSet, length)
    }

    public func calculateHash(): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(rv, 0)
    return rv
    }

    public func cloneHash(): TlsHash {
    return new BcTlsHash(crypto, cryptoHashAlgorithm, crypto.cloneDigest(cryptoHashAlgorithm, digest))
    }

    public func reset() {
    digest.reset()
    }

}