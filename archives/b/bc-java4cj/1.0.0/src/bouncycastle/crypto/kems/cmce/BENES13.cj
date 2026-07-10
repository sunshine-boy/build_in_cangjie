// BENES13.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.cmce.BENES13
// 模块: bouncycastle::crypto::kems::cmce

class BENES13 {

    public func support_gen(s: Array<Int16>, c: Array<Int8>) {
    var a: Int16
    int i, j
    byte[][] L = new byte[GFBITS][(1 << GFBITS) / 8]
    while (i < GFBITS) {
        while (j < (1 << GFBITS) / 8) {
            L[i][j] = 0
            j++
        }
        i++
    }
    while (i < (1 << GFBITS)) {
        a = Utils.bitrev((short)i, GFBITS)
        while (j < GFBITS) {
            L[j][i / 8] |= ((a >> j) & 1) << (i % 8)
            j++
        }
        i++
    }
    while (j < GFBITS) {
        apply_benes(L[j], c, 0)
        j++
    }
    while (i < SYS_N) {
        s[i] = 0
        while (j >= 0) {
            s[i] <<= 1
            s[i] |= (L[j][i / 8] >> (i % 8)) & 1
            j--
        }
        i++
    }
    }

}