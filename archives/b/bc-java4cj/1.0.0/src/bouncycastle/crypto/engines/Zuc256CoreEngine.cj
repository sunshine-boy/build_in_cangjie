// Zuc256CoreEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.Zuc256CoreEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Memoable

class Zuc256CoreEngine {

    public func getMaxIterations(): Int64 {
    return 625
    }

    public func getAlgorithmName(): String {
    return "Zuc-256"
    }

    static public func MAKEU31(a: Int8, b: Int8, c: Int8, d: Int8): Int64 {
    return (((a & 0xFF) << 23) | ((b & 0xFF) << 16) | ((c & 0xFF) << 8) | (d & 0xFF))
    }

    public func setKeyAndIV(pLFSR: Array<final int>, k: Array<final byte>, iv: Array<final byte>) {
    // Check lengths
    engths */        if (k == null || k.size != 32)        {
            throw new IllegalArgumentException("A key of 32 bytes is needed");
        }
    if (iv == null || iv.size != 25)        {
            throw new IllegalArgumentException("An IV of 25 bytes is needed") {
    }
    // expand key and IV
    and IV */        pLFSR[0] = MAKEU31(k[0], theD[0], k[21], k[16])
    pLFSR[1] = MAKEU31(k[1], theD[1], k[22], k[17])
    pLFSR[2] = MAKEU31(k[2], theD[2], k[23], k[18])
    pLFSR[3] = MAKEU31(k[3], theD[3], k[24], k[19])
    pLFSR[4] = MAKEU31(k[4], theD[4], k[25], k[20])
    pLFSR[5] = MAKEU31(iv[0], (byte)(theD[5] | (iv[17] & 0x3F)), k[5], k[26])
    pLFSR[6] = MAKEU31(iv[1], (byte)(theD[6] | (iv[18] & 0x3F)), k[6], k[27])
    pLFSR[7] = MAKEU31(iv[10], (byte)(theD[7] | (iv[19] & 0x3F)), k[7], iv[2])
    pLFSR[8] = MAKEU31(k[8], (byte)(theD[8] | (iv[20] & 0x3F)), iv[3], iv[11])
    pLFSR[9] = MAKEU31(k[9], (byte)(theD[9] | (iv[21] & 0x3F)), iv[12], iv[4])
    pLFSR[10] = MAKEU31(iv[5], (byte)(theD[10] | (iv[22] & 0x3F)), k[10], k[28])
    pLFSR[11] = MAKEU31(k[11], (byte)(theD[11] | (iv[23] & 0x3F)), iv[6], iv[13])
    pLFSR[12] = MAKEU31(k[12], (byte)(theD[12] | (iv[24] & 0x3F)), iv[7], iv[14])
    pLFSR[13] = MAKEU31(k[13], theD[13], iv[15], iv[8])
    pLFSR[14] = MAKEU31(k[14], (byte)(theD[14] | ((k[31] >>> 4) & 0xF)), iv[16], iv[9])
    pLFSR[15] = MAKEU31(k[15], (byte)(theD[15] | (k[31] & 0xF)), k[30], k[29])
    }

    public func copy(): Memoable {
    return Zuc256CoreEngine(this)
    }

    public func reset(pState: final Memoable) {
    final Zuc256CoreEngine e = (Zuc256CoreEngine)pState
    super.reset(pState)
    theD = e.theD
    }

}