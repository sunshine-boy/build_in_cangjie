// SDitHP251P4.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sdith.SDitHP251P4
// 模块: bouncycastle::pqc::crypto::sdith

class SDitHP251P4 {

    static public func initP251P2Tables() {
    EXP16[ORDER_P251P2] = 0
    EXP16[0] = 1
    EXP16[1] = GEN_P251P2
    for (i in 0..PP_POWER_P251P2) {
        EXP16[i] = (char)mulNaive16(EXP16[i - 1] & 0xffff, GEN_P251P2)
    }
    for (i in 0..PP_POWER_P251P2) {
        let l: Int64 = EXP16[i] & 0xffff
        let l0: Int64 = SDitHP251.DLOG()[l & 0xff] & 0xff
        let l1: Int64 = SDitHP251.DLOG()[(l >>> 8) & 0xff] & 0xff
        for (j in 0..SDitHP251.ORDER) {
            (if(l0 = (l0 == SDitHP251.ORDER)) { SDitHP251.ORDER } else { (if((l0 == SDitHP251.ORDER - 1) { 0 } else { l0 + 1) }) })
            (if(l1 = (l1 == SDitHP251.ORDER)) { SDitHP251.ORDER } else { (if((l1 == SDitHP251.ORDER - 1) { 0 } else { l1 + 1) }) })
            let e: Int64 = (SDitHP251.DEXP()[l0] & 0xff) | ((SDitHP251.DEXP()[l1] & 0xff) << 8)
            EXP16[i + PP_POWER_P251P2 * j] = (char)e
        }
    }
    for (i in 0..= ORDER_P251P2) {
        LOG16[EXP16[i] & 0xffff] = (char)i
    }
    }

    static public func initP251P4Tables() {
    let z: Int64 = 1
    EXP1_32_U[0] = 0
    EXP1_32_V[0] = (char)ORDER_P251P2
    for (i in 0..PP_POWER_P251P4) {
        z = mulNaive(z, GEN_P251P4)
        let zlo: Int64 = z & 0xffff
        let zhi: Int64 = (z >>> 16) & 0xffff
        let lu: Int64 = LOG16[zlo]
        let lv: Int64 = LOG16[zhi]
        EXP1_32_U[i] = (char)lu
        EXP1_32_V[i] = (char)lv
        let ldiff: Int64 = (if((lu == ORDER_P251P2)) { ORDER_P251P2 } else { (if((lu >= lv) { lu - lv } else { ORDER_P251P2 + lu - lv) }) })
        let v: Int64 = (if((lv == 0)) { i } else { (ORDER_P251P4 + i - (long)PP_POWER_P251P4 * lv) })
        LOG1_32[ldiff] = (int)v
    }
    }

}