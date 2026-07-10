// BcSSL3HMAC.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcSSL3HMAC
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::Digest
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::TlsHMAC
use bouncycastle::util::Arrays

class BcSSL3HMAC {

    public func setKey(key: Array<Int8>, keyOff: Int64, keyLen: Int64) {
    this.secret = TlsUtils.copyOfRangeExact(key, keyOff, keyOff + keyLen)
    reset()
    }

    public func update(in: Array<Int8>, inOff: Int64, len: Int64) {
    digest.update(in, inOff, len)
    }

    public func calculateMAC(): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(digest.getDigestSize())
    doFinal(result, 0)
    return result
    }

    public func getInternalBlockSize(): Int64 {
    return ((ExtendedDigest)digest).getByteLength()
    }

    public func getMacLength(): Int64 {
    return digest.getDigestSize()
    }

    public func reset() {
    digest.reset()
    digest.update(secret, 0, secret.size)
    digest.update(IPAD, 0, padLength)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64) {
    let tmp: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(tmp, 0)
    digest.update(secret, 0, secret.size)
    digest.update(OPAD, 0, padLength)
    digest.update(tmp, 0, tmp.size)
    digest.doFinal(out, outOff)
    reset()
    }

    static public func genPad(b: Int8, count: Int64): Array<Int8> {
    let padding: Array<Int8> = Array<Int8>(count)
    padding.fill(b)
    return padding
    }

}