// AESEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.AESEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::Digest

class AESEngine {

    public func init(encrypt: Bool, keyBytes: Array<Int8>) {
    this.forEncryption = encrypt
    this.key = java.util.Array::copyOf(keyBytes, BLOCK_SIZE)
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (key == null) throw new IllegalStateException("AES not initialized") {
    }
    for (i in 0..BLOCK_SIZE) {
        out[outOff + i] = (byte)(in[inOff + i] ^ key[i])
    }
    return BLOCK_SIZE
    }

    public func getAlgorithmName(): String {
    return "AES"
    }

}