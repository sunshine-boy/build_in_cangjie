// JcaTlsHash.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsHash
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::crypto::TlsHash
use std::security

class for {

    public func update(data: Array<Int8>, offSet: Int64, length: Int64) {
    digest.update(data, offSet, length)
    }

    public func calculateHash(): Array<Int8> {
    return digest.digest()
    }

    public func cloneHash(): TlsHash {
    try        {
            return new JcaTlsHash((MessageDigest)digest.clone());
        }
    catch (CloneNotSupportedException e)        {
            throw new UnsupportedOperationException("unable to clone digest");
        }
    }

    public func reset() {
    digest.reset()
    }

}