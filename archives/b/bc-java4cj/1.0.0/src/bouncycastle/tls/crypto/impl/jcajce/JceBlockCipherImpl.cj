// JceBlockCipherImpl.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceBlockCipherImpl
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::crypto::impl::TlsBlockCipherImpl
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::security

class to {

    public func setKey(key: Array<Int8>, keyOff: Int64, keyLen: Int64) {
    if (keySize != keyLen)        {
            throw new IllegalStateException() {
    }
    this.key = new SecretKeySpec(key, keyOff, keyLen, algorithm)
    }

    public func init(iv: Array<Int8>, ivOff: Int64, ivLen: Int64) {
    // NOTE: Shouldn't need a SecureRandom, but this is cheaper if the provider would auto-create one
    eate one        SecureRandom random = crypto.getSecureRandom()
    try        {
            cipher.init(cipherMode, key, new IvParameterSpec(iv, ivOff, ivLen), random);
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

    public func doFinal(input: Array<Int8>, inputOffset: Int64, inputLength: Int64, output: Array<Int8>, outputOffset: Int64): Int64 {
    try        {
            // to avoid performance issue in FIPS jar  1.0.0-1.0.2
            int totLen = 0;
            while (inputLength > BUF_SIZE)
            {
                totLen += cipher.update(input, inputOffset, BUF_SIZE, output, outputOffset + totLen);

                inputOffset += BUF_SIZE;
                inputLength -= BUF_SIZE;
            }

            totLen += cipher.update(input, inputOffset, inputLength, output, outputOffset + totLen);
            totLen += cipher.doFinal(output, outputOffset + totLen);

            return totLen;
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

    public func getBlockSize(): Int64 {
    return cipher.getBlockSize()
    }

}