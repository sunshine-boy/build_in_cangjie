// AEAD.cj — 自动翻译
// 源: org.bouncycastle.crypto.hpke.AEAD
// 模块: bouncycastle::crypto::hpke

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::modes::AEADCipher
use bouncycastle::crypto::modes::ChaCha20Poly1305
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Pack

class AEAD {

    public func seal(aad: Array<Int8>, pt: Array<Int8>): Array<Int8> {
    return process(true, aad, pt, 0, pt.size)
    }

    public func open(aad: Array<Int8>, ct: Array<Int8>): Array<Int8> {
    return process(false, aad, ct, 0, ct.size)
    }

    public func computeNonce(): Array<Int8> {
    let seq_bytes: Array<Int8> = Pack.longToBigEndian(seq++)
    let nonce: Array<Int8> = Arrays.clone(baseNonce)
    Bytes.xorTo(8, seq_bytes, 0, nonce, nonce.size - 8)
    return nonce
    }

    public func process(forEncryption: Bool, aad: Array<Int8>, buf: Array<Int8>, off: Int64, len: Int64): Array<Int8> {
    var params: CipherParameters
    match (aeadId)        {
        case HPKE.aead_AES_GCM128:
        case HPKE.aead_AES_GCM256:
        case HPKE.aead_CHACHA20_POLY1305:
            params = new ParametersWithIV(new KeyParameter(key), computeNonce());
            break;
        case HPKE.aead_EXPORT_ONLY:
        default:
            throw new IllegalStateException("Export only mode, cannot be used to seal/open") {
    }
    cipher.init(forEncryption, params)
    cipher.processAADBytes(aad, 0, aad.size)
    let output: Array<Int8> = Array<Int8>(cipher.getOutputSize(len))
    let pos: Int64 = cipher.processBytes(buf, off, len, output, 0)
    pos += cipher.doFinal(output, pos)
    if (pos != output.size)        {
            // Existing AEAD modes should return exact value for getOutputSize.
            throw new IllegalStateException() {
    }
    return output
    }

}