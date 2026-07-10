// WotsPlus.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.WotsPlus
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class WotsPlus {

    public func sign(M: Array<Int8>, skSeed: Array<Int8>, pkSeed: Array<Int8>, paramAdrs: ADRS): Array<Int8> {
    let adrs: ADRS = ADRS(paramAdrs)
    let msg: Array<Int64> = Array<Int64>(engine.WOTS_LEN)
    // convert message to base w
    to base w        base_w(M, 0, w, msg, 0, engine.WOTS_LEN1)
    // compute checksum
    checksum        int csum = 0
    for (i in 0..engine.WOTS_LEN1) {
        csum += w - 1 - msg[i]
    }
    // convert csum to base w
    to base w        if ((engine.WOTS_LOGW % 8) != 0)        {
            csum = csum << (8 - ((engine.WOTS_LEN2 * engine.WOTS_LOGW) % 8));
        }
    let len_2_bytes: Int64 = (engine.WOTS_LEN2 * engine.WOTS_LOGW + 7) / 8
    let csum_bytes: Array<Int8> = Pack.intToBigEndian(csum)
    base_w(csum_bytes, 4 - len_2_bytes, w, msg, engine.WOTS_LEN1, engine.WOTS_LEN2)
    byte[][] sig = new byte[engine.WOTS_LEN][]
    for (i in 0..engine.WOTS_LEN) {
        adrs.setTypeAndClear(ADRS.WOTS_PRF)
        adrs.setKeyPairAddress(paramAdrs.getKeyPairAddress())
        adrs.setChainAddress(i)
        adrs.setHashAddress(0)
        let sk: Array<Int8> = engine.PRF(pkSeed, skSeed, adrs)
        adrs.setTypeAndClear(ADRS.WOTS_HASH)
        adrs.setKeyPairAddress(paramAdrs.getKeyPairAddress())
        adrs.setChainAddress(i)
        adrs.setHashAddress(0)
        sig[i] = chain(sk, 0, msg[i], pkSeed, adrs)
    }
    return Arrays.concatenate(sig)
    }

    public func pkFromSig(sig: Array<Int8>, M: Array<Int8>, pkSeed: Array<Int8>, adrs: ADRS): Array<Int8> {
    let wotspkADRS: ADRS = ADRS(adrs)
    let msg: Array<Int64> = Array<Int64>(engine.WOTS_LEN)
    // convert message to base w
    to base w        base_w(M, 0, w, msg, 0, engine.WOTS_LEN1)
    // compute checksum
    checksum        int csum = 0
    for (i in 0..engine.WOTS_LEN1) {
        csum += w - 1 - msg[i]
    }
    // convert csum to base w
    to base w        csum = csum << (8 - ((engine.WOTS_LEN2 * engine.WOTS_LOGW) % 8))
    let len_2_bytes: Int64 = (engine.WOTS_LEN2 * engine.WOTS_LOGW + 7) / 8
    let csum_bytes: Array<Int8> = Pack.intToBigEndian(csum)
    base_w(csum_bytes, 4 - len_2_bytes, w, msg, engine.WOTS_LEN1, engine.WOTS_LEN2)
    let sigI: Array<Int8> = Array<Int8>(engine.N)
    byte[][] tmp = new byte[engine.WOTS_LEN][]
    for (i in 0..engine.WOTS_LEN) {
        adrs.setChainAddress(i)
        Array::copyOf(sig,  engine.N)
        tmp[i] = chain(sigI, msg[i], w - 1 - msg[i], pkSeed, adrs)
    }
    wotspkADRS.setTypeAndClear(ADRS.WOTS_PK)
    wotspkADRS.setKeyPairAddress(adrs.getKeyPairAddress())
    return engine.T_l(pkSeed, wotspkADRS, Arrays.concatenate(tmp))
    }

}