// JceTlsHMAC.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceTlsHMAC
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::tls::crypto::TlsHMAC
use bouncycastle::util::Exceptions
use javax::crypto::Mac
use javax::crypto::ShortBufferException
use javax::crypto::spec::SecretKeySpec
use std::security

class for {

    public func setKey(key: Array<Int8>, keyOff: Int64, keyLen: Int64) {
    try        {
            hmac.init(new SecretKeySpec(key, keyOff, keyLen, algorithm));
        }
    catch (InvalidKeyException e)        {
            throw Exceptions.illegalArgumentException(e.getMessage(), e);
        }
    }

    public func update(input: Array<Int8>, inOff: Int64, length: Int64) {
    hmac.update(input, inOff, length)
    }

    public func calculateMAC(): Array<Int8> {
    return hmac.doFinal()
    }

    public func getInternalBlockSize(): Int64 {
    return internalBlockSize
    }

    public func getMacLength(): Int64 {
    return hmac.getMacLength()
    }

    public func reset() {
    hmac.reset()
    }

}