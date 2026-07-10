// CombinedHash.cj — 自动翻译
// 源: org.bouncycastle.tls.CombinedHash
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsHash
use bouncycastle::util::Arrays

class CombinedHash {

    public func update(input: Array<Int8>, inOff: Int64, len: Int64) {
    md5.update(input, inOff, len)
    sha1.update(input, inOff, len)
    }

    public func calculateHash(): Array<Int8> {
    if (null != context && TlsUtils.isSSL(context))        {
            SSL3Utils.completeCombinedHash(context, md5, sha1) {
    }
    return Arrays.concatenate(md5.calculateHash(), sha1.calculateHash())
    }

    public func cloneHash(): TlsHash {
    return CombinedHash(this)
    }

    public func reset() {
    md5.reset()
    sha1.reset()
    }

}