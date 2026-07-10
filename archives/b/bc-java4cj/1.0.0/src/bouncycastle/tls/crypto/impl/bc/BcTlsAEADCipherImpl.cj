// BcTlsAEADCipherImpl.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsAEADCipherImpl
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::modes::AEADBlockCipher
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::impl::TlsAEADCipherImpl
use bouncycastle::util::Arrays
use std::io

class BcTlsAEADCipherImpl {

    public func setKey(key: Array<Int8>, keyOff: Int64, keyLen: Int64) {
    this.key = new KeyParameter(key, keyOff, keyLen)
    }

    public func init(nonce: Array<Int8>, macSize: Int64) {
    cipher.init(isEncrypting, new AEADParameters(key, macSize * 8, nonce, null))
    }

    public func getOutputSize(inputLength: Int64): Int64 {
    return cipher.getOutputSize(inputLength)
    }

    public func doFinal(additionalData: Array<Int8>, input: Array<Int8>, inputOffset: Int64, inputLength: Int64, output: Array<Int8>, outputOffset: Int64): Int64 {
    if (!Arrays.isNullOrEmpty(additionalData))        {
            cipher.processAADBytes(additionalData, 0, additionalData.size) {
    }
    let len: Int64 = cipher.processBytes(input, inputOffset, inputLength, output, outputOffset)
    try        {
            len += cipher.doFinal(output, outputOffset + len);
        }
    catch (InvalidCipherTextException e)        {
            throw new TlsFatalAlert(AlertDescription.bad_record_mac, e);
        }
    return len
    }

}