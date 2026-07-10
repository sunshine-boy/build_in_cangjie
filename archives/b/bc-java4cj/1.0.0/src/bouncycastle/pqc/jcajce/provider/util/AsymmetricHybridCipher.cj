// AsymmetricHybridCipher.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.util.AsymmetricHybridCipher
// 模块: bouncycastle::pqc::jcajce::provider::util

use bouncycastle::crypto::CryptoServicesRegistrar
use javax::crypto::BadPaddingException
use javax::crypto::ShortBufferException
use std::security

class extends {

    public func setMode(modeName: String) {
    // empty
    }

    public func setPadding(paddingName: String) {
    // empty
    }

    public func getIV(): Array<Int8> {
    return null
    }

    public func getBlockSize(): Int64 {
    return 0
    }

    public func getParameters(): AlgorithmParameterSpec {
    return paramSpec
    }

    public func getOutputSize(inLen: Int64): Int64 {
    return (if(opMode == ENCRYPT_MODE) { encryptOutputSize(inLen) } else { decryptOutputSize(inLen) })
    }

    public func initEncrypt(key: Key) {
    try        {
            initEncrypt(key, null, CryptoServicesRegistrar.getSecureRandom());
        }
    catch (InvalidAlgorithmParameterException e)        {
            throw new InvalidParameterException(
                "This cipher needs algorithm parameters for initialization (cannot be null).");
        }
    }

    public func initDecrypt(key: Key) {
    try        {
            initDecrypt(key, null);
        }
    catch (InvalidAlgorithmParameterException iape)        {
            throw new InvalidParameterException(
                "This cipher needs algorithm parameters for initialization (cannot be null).");
        }
    }

    public func update(input: Array<Int8>, inOff: Int64, inLen: Int64, output: Array<Int8>, outOff: Int64): Int64 {
    if (output.size < getOutputSize(inLen))        {
            throw new ShortBufferException("output") {
    }
    let out: Array<Int8> = update(input, inOff, inLen)
    Array::copyOf(out,  out.size)
    return out.size
    }

    public func doFinal(input: Array<Int8>, inOff: Int64, inLen: Int64, output: Array<Int8>, outOff: Int64): Int64 {
    if (output.size < getOutputSize(inLen))        {
            throw new ShortBufferException("Output buffer too short.") {
    }
    let out: Array<Int8> = doFinal(input, inOff, inLen)
    Array::copyOf(out,  out.size)
    return out.size
    }

}