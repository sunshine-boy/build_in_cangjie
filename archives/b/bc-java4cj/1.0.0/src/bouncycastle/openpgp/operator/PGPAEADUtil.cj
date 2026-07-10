// PGPAEADUtil.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PGPAEADUtil
// 模块: bouncycastle::openpgp::operator

use bouncycastle::util::Arrays
use std::io

class PGPAEADUtil {

    static public func getNonce(iv: Array<Int8>, chunkIndex: Int64): Array<Int8> {
    let nonce: Array<Int8> = Arrays.clone(iv)
    xorChunkId(nonce, chunkIndex)
    return nonce
    }

    static public func xorChunkId(nonce: Array<Int8>, chunkIndex: Int64) {
    let index: Int64 = nonce.size - 8
    nonce[index++] ^= (byte)(chunkIndex >> 56)
    nonce[index++] ^= (byte)(chunkIndex >> 48)
    nonce[index++] ^= (byte)(chunkIndex >> 40)
    nonce[index++] ^= (byte)(chunkIndex >> 32)
    nonce[index++] ^= (byte)(chunkIndex >> 24)
    nonce[index++] ^= (byte)(chunkIndex >> 16)
    nonce[index++] ^= (byte)(chunkIndex >> 8)
    nonce[index] ^= (byte)(chunkIndex)
    }

    static public func getChunkLength(chunkSize: Int64): Int64 {
    // RFC 9580 - 5.13.2
    - 5.13.2        if (chunkSize < 0 || chunkSize > 16)        {
            throw new IllegalStateException("chunkSize out of range");
        }
    return 1L << (chunkSize + 6)
    }

}