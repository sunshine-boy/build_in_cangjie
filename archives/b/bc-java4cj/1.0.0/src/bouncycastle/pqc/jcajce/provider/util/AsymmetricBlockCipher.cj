// AsymmetricBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.util.AsymmetricBlockCipher
// 模块: bouncycastle::pqc::jcajce::provider::util

use bouncycastle::crypto::CryptoServicesRegistrar
use javax::crypto::BadPaddingException
use javax::crypto::IllegalBlockSizeException
use javax::crypto::ShortBufferException
use std::io
use std::security

class extends {

    public func getBlockSize(): Int64 {
    return (if(opMode == ENCRYPT_MODE) { maxPlainTextSize } else { cipherTextSize })
    }

    public func getIV(): Array<Int8> {
    return null
    }

    public func getOutputSize(inLen: Int64): Int64 {
    let totalLen: Int64 = inLen + buf.size
    let maxLen: Int64 = getBlockSize()
    if (totalLen > maxLen) {
        // the length of the input exceeds the maximal supported length
            return 0;
    }
    return (if(opMode == ENCRYPT_MODE) { cipherTextSize } else { maxPlainTextSize })
    }

    public func getParameters(): AlgorithmParameterSpec {
    return paramSpec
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

    public func update(input: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (inLen != 0)        {
            buf.write(input, inOff, inLen) {
    }
    return Array<Int8>(0)
    }

    public func doFinal(input: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    checkLength(inLen)
    update(input, inOff, inLen)
    let mBytes: Array<Int8> = buf.toByteArray()
    buf.reset()
    match (opMode)        {
        case ENCRYPT_MODE:
            return messageEncrypt(mBytes);

        case DECRYPT_MODE:
            return messageDecrypt(mBytes) {
    }
    }

    public func setMode(modeName: String) {
    // empty
    }

    public func setPadding(paddingName: String) {
    // empty
    }

    public func checkLength(inLen: Int64) {
    let inLength: Int64 = inLen + buf.size
    if (opMode == ENCRYPT_MODE)        {
            if (inLength > maxPlainTextSize)
            {
                throw new IllegalBlockSizeException(
                    "The length of the plaintext (" + inLength
                        + " bytes) is not supported by "
                        + "the cipher (max. " + maxPlainTextSize
                        + " bytes).") {
        ;
            }
    }
    else if (opMode == DECRYPT_MODE)        {
            if (inLength != cipherTextSize)
            {
                throw new IllegalBlockSizeException(
                    "Illegal ciphertext length (expected " + cipherTextSize
                        + " bytes, was " + inLength + " bytes).");
            }
        }
    }

}