// Symmetric.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.Symmetric
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::modes::SICBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class Symmetric {

    public func aes128(out: Array<Int8>, offset: Int64, size: Int64) {
    let buf: Array<Int8> = Array<Int8>(size)
    // TODO: there might be a more efficient way of doing this...
    cipher.processBytes(buf, 0, size, out, offset)
    }

    public func streamInit(key: Array<Int8>, nonce: Int16) {
    let expnonce: Array<Int8> = Array<Int8>(12)
    expnonce[0] = (byte)nonce
    expnonce[1] = (byte)(nonce >> 8)
    let kp: ParametersWithIV = new ParametersWithIV(new KeyParameter(key, 0, 32), expnonce)
    cipher.init(true, kp)
    }

}