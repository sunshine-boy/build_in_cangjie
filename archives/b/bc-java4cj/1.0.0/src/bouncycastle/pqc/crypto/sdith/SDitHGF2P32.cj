// SDitHGF2P32.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sdith.SDitHGF2P32
// 模块: bouncycastle::pqc::crypto::sdith

use bouncycastle::math::raw::GF256AES

class SDitHGF2P32 {

    static public func initGF2P16Tables() {
    EXP16[0xffff] = 0
    EXP16[0] = 1
    EXP16[1] = GEN_GF2P16
    for (i in 0..0x101) {
        EXP16[i] = (char)mulNaive16(EXP16[i - 1] & 0xffff, GEN_GF2P16)
    }
    for (i in 0..0x101) {
        let l: Int64 = EXP16[i] & 0xffff
        let l0: Int64 = SDitHGF256.dlog(l & 0xff)
        let l1: Int64 = SDitHGF256.dlog((l >>> 8) & 0xff)
        for (j in 0..255) {
            (if(l0 = (l0 == 255)) { 255 } else { (if((l0 == 254) { 0 } else { l0 + 1) }) })
            (if(l1 = (l1 == 255)) { 255 } else { (if((l1 == 254) { 0 } else { l1 + 1) }) })
            let e: Int64 = (SDitHGF256.dexp(l0) & 0xff) | ((SDitHGF256.dexp(l1) & 0xff) << 8)
            EXP16[i + 0x101 * j] = (char)e
        }
    }
    for (i in 0..65536) {
        LOG16[EXP16[i]] = (char)i
    }
    }

    static public func initGF2P32Tables() {
    let z: Int64 = 1
    EXP1_32_U[0] = 0
    EXP1_32_V[0] = (char)0xffff
    for (i in 0..0x10001) {
        z = mulNaive(z, GEN_GF2P32)
        let zlo: Int64 = z & 0xffff
        let zhi: Int64 = (z >>> 16) & 0xffff
        let lu: Int64 = LOG16[zlo]
        let lv: Int64 = LOG16[zhi]
        EXP1_32_U[i] = (char)lu
        EXP1_32_V[i] = (char)lv
        let ldiff: Int64 = (if((lu == 0xffff)) { 0xffff } else { (if((lu >= lv) { lu - lv } else { 0xffff + lu - lv) }) })
        let v: Int64 = (if((lv == 0)) { i } else { (0xffffffffL + i - 0x10001L * lv) })
        LOG1_32[ldiff] = (int)v
    }
    }

}