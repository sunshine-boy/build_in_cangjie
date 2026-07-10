// CipherSpiExt.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.util.CipherSpiExt
// 模块: bouncycastle::pqc::jcajce::provider::util

use javax::crypto::BadPaddingException
use javax::crypto::CipherSpi
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::ShortBufferException
use std::security

class extends {

    public func engineInit(opMode: Int64, key: java.security.Key, random: java.security.SecureRandom) {
    try        {
            engineInit(opMode, key,
                (java.security.spec.AlgorithmParameterSpec)null, random);
        }
    catch (java.security.InvalidAlgorithmParameterException e)        {
            throw new InvalidParameterException(e.getMessage());
        }
    }

    public func engineDoFinal(input: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    return doFinal(input, inOff, inLen)
    }

    public func engineGetBlockSize(): Int64 {
    return getBlockSize()
    }

    public func engineGetKeySize(key: java.security.Key): Int64 {
    if (!(key instanceof Key))        {
            throw new java.security.InvalidKeyException("Unsupported key.") {
    }
    return getKeySize((Key)key)
    }

    public func engineGetIV(): Array<Int8> {
    return getIV()
    }

    public func engineGetOutputSize(inLen: Int64): Int64 {
    return getOutputSize(inLen)
    }

    public func engineSetMode(modeName: String) {
    setMode(modeName)
    }

    public func engineSetPadding(paddingName: String) {
    setPadding(paddingName)
    }

    public func engineUpdate(input: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    return update(input, inOff, inLen)
    }

    public func update(input: Array<Int8>): Array<Int8> {
    return update(input, 0, input.size)
    }

    public func doFinal(): Array<Int8> {
    return doFinal(null, 0, 0)
    }

}