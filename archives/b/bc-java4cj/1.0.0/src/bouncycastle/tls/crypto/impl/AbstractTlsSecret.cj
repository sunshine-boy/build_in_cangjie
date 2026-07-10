// AbstractTlsSecret.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.AbstractTlsSecret
// 模块: bouncycastle::tls::crypto::impl

use bouncycastle::tls::crypto::TlsEncryptor
use bouncycastle::tls::crypto::TlsHMAC
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use std::io

class for {

    static public func copyData(other: AbstractTlsSecret): Array<Int8> {
    return other.copyData()
    }

    public func checkAlive() {
    if (data == null)        {
            throw new IllegalStateException("Secret has already been extracted or destroyed") {
    }
    }

    public func calculateHMAC(cryptoHashAlgorithm: Int64, buf: Array<Int8>, off: Int64, len: Int64): Array<Int8> {
    checkAlive()
    let hmac: TlsHMAC = getCrypto().createHMACForHash(cryptoHashAlgorithm)
    hmac.setKey(data, 0, data.size)
    hmac.update(buf, off, len)
    return hmac.calculateMAC()
    }

    public func destroy() {
    if (data != null)        {
            // TODO Is there a way to ensure the data is really overwritten?
            data.fill((byte)0) {
        ;
            this.data = null
    }
    }

    public func encrypt(encryptor: TlsEncryptor): Array<Int8> {
    checkAlive()
    return encryptor.encrypt(data, 0, data.size)
    }

    public func extract(): Array<Int8> {
    checkAlive()
    let result: Array<Int8> = data
    this.data = null
    return result
    }

    public func isAlive(): Bool {
    return null != data
    }

}