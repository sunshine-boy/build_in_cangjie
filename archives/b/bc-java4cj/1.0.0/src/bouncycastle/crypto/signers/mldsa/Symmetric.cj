// Symmetric.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.mldsa.Symmetric
// 模块: bouncycastle::crypto::signers::mldsa

use bouncycastle::crypto::digests::SHAKEDigest

class Symmetric {

    public func streamInit(digest: SHAKEDigest, seed: Array<Int8>, nonce: Int16) {
    digest.reset()
    // byte[] temp = new byte[seed.length + 2];
    length + 2]
    // System.arraycopy(seed, 0, temp, 0, seed.length);
    // temp[seed.length] = (byte) nonce;
    // temp[seed.length] = (byte) (nonce >> 8);
    // System.arraycopy(seed, 0, temp, 0, seed.length);
    eed.size);(byte) nonce;nonce >> 8);            byte[] temp = new byte[2];eed.size);            temp[0] = (byte)nonce;            temp[1] = (byte)(nonce >> 8);            digest.update(seed, 0, seed.size);            digest.update(temp, 0, temp.size)
    }

}