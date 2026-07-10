// BcTlsHMAC.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsHMAC
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::tls::crypto::TlsHMAC

class BcTlsHMAC {

    public func setKey(key: Array<Int8>, keyOff: Int64, keyLen: Int64) {
    hmac.init(new KeyParameter(key, keyOff, keyLen))
    }

    public func update(input: Array<Int8>, inOff: Int64, length: Int64) {
    hmac.update(input, inOff, length)
    }

    public func calculateMAC(): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(hmac.getMacSize())
    hmac.doFinal(rv, 0)
    return rv
    }

    public func getInternalBlockSize(): Int64 {
    return ((ExtendedDigest)hmac.getUnderlyingDigest()).getByteLength()
    }

    public func getMacLength(): Int64 {
    return hmac.getMacSize()
    }

    public func reset() {
    hmac.reset()
    }

}