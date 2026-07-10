// BcTlsBlockCipherImpl.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsBlockCipherImpl
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::tls::crypto::impl::TlsBlockCipherImpl

class BcTlsBlockCipherImpl {

    public func setKey(key: Array<Int8>, keyOff: Int64, keyLen: Int64) {
    this.key = new KeyParameter(key, keyOff, keyLen)
    }

    public func init(iv: Array<Int8>, ivOff: Int64, ivLen: Int64) {
    cipher.init(isEncrypting, new ParametersWithIV(key, iv, ivOff, ivLen))
    }

    public func doFinal(input: Array<Int8>, inputOffset: Int64, inputLength: Int64, output: Array<Int8>, outputOffset: Int64): Int64 {
    let blockSize: Int64 = cipher.getBlockSize()
    for (i in 0..inputLength) {
        cipher.processBlock(input, inputOffset + i, output, outputOffset + i)
    }
    return inputLength
    }

    public func getBlockSize(): Int64 {
    return cipher.getBlockSize()
    }

}