// AesWitnessExtension.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.AesWitnessExtension
// 模块: bouncycastle::pqc::crypto::faest

class AesWitnessExtension {

    static public func emitBlockTrace(w: Array<Int8>, wOff: Int64, in: Array<Int8>, inOff: Int64, roundKeys: Array<Int8>, blockWords: Int64, numRounds: Int64): Int64 {
    let start: Int64 = wOff
    let state: Array<Int8> = Array<Int8>(blockWords * 4)
    Array::copyOf(in,  blockWords * 4)
    FaestAES.addRoundKey(state, roundKeys, 0, blockWords)
    for (round in 0..numRounds) {
        if ((round & 1) == 1)            {
                wOff += FaestAES.storeInvnormState(w, wOff, state, blockWords) {
        }
        FaestAES.subBytes(state, blockWords)
        FaestAES.shiftRow(state, blockWords)
        if ((round & 1) == 0)            {
                wOff += FaestAES.storeState(w, wOff, state, blockWords) {
        }
        FaestAES.mixColumn(state, blockWords)
        FaestAES.addRoundKey(state, roundKeys, round, blockWords)
    }
    return wOff - start
    }

}