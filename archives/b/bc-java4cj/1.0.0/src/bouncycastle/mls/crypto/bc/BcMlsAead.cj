// BcMlsAead.cj — 自动翻译
// 源: org.bouncycastle.mls.crypto.bc.BcMlsAead
// 模块: bouncycastle::mls::crypto::bc

use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::hpke::HPKE
use bouncycastle::crypto::modes::AEADCipher
use bouncycastle::crypto::modes::ChaCha20Poly1305
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::mls::crypto::MlsAead
use bouncycastle::util::Arrays

class BcMlsAead {

    public func getKeySize(): Int64 {
    match (aeadId) {
        case HPKE.aead_AES_GCM128 =>
        return 16
        case HPKE.aead_AES_GCM256 =>
        case HPKE.aead_CHACHA20_POLY1305 =>
        return 32
    }
    return -1
    }

    public func getNonceSize(): Int64 {
    match (aeadId) {
        case HPKE.aead_AES_GCM128 =>
        case HPKE.aead_AES_GCM256 =>
        case HPKE.aead_CHACHA20_POLY1305 =>
        return 12
    }
    return -1
    }

    public func open(key: Array<Int8>, nonce: Array<Int8>, aad: Array<Int8>, ct: Array<Int8>): Array<Int8> {
    return crypt(false, key, nonce, aad, ct)
    }

    public func seal(key: Array<Int8>, nonce: Array<Int8>, aad: Array<Int8>, pt: Array<Int8>): Array<Int8> {
    return crypt(true, key, nonce, aad, pt)
    }

    public func crypt(forEncryption: Bool, key: Array<Int8>, nonce: Array<Int8>, aad: Array<Int8>, input: Array<Int8>): Array<Int8> {
    cipher.init(forEncryption, new ParametersWithIV(new KeyParameter(key), nonce))
    if (aad != null)        {
            cipher.processAADBytes(aad, 0, aad.size) {
    }
    let output: Array<Int8> = Array<Int8>(cipher.getOutputSize(input.size))
    let len: Int64 = cipher.processBytes(input, 0, input.size, output, 0)
    len += cipher.doFinal(output, len)
    if (len < output.size)        {
            return Arrays.copyOf(output, len) {
    }
    return output
    }

}