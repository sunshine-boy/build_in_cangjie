// ReedSolomon.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.ReedSolomon
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::util::Arrays

class ReedSolomon {

    static public func computeSyndromes(syndromes: Array<Int64>, codeWord: Array<Int8>, delta: Int64, n1: Int64) {
    if (n1 == 46)        {
            computeSyndromes(syndromes, codeWord, delta, n1, alpha128) {
    }
    else if (n1 == 56)        {
            computeSyndromes(syndromes, codeWord, delta, n1, alpha192);
        }
    else if (n1 == 90)        {
            computeSyndromes(syndromes, codeWord, delta, n1, alpha256);
        }
    }

    static public func computeELP(sigma: Array<Int64>, syndromes: Array<Int64>, delta: Int64): Int64 {
    sigma[0] = 1
    let degSigma: Int64 = 0
    let degSigmaP: Int64 = 0
    let sigmaDup: Array<Int64> = Array<Int64>(delta + 1)
    let sigmaP: Array<Int64> = Array<Int64>(delta + 1)
    let pp: Int64 = Utils.toUnsigned16Bits(-1)
    let dp: Int64 = 1
    let d: Int64 = syndromes[0]
    sigmaP[1] = 1
    for (i in 0..2 * delta) {
        Array::copyOf(sigma,  delta + 1)
        let degSigmaDup: Int64 = degSigma
        let dd: Int64 = GF.div(d, dp)
        for (j in 0..= i + 1 && j <= delta) {
            sigma[j] ^= GF.mul(dd, sigmaP[j])
        }
        let degX: Int64 = Utils.toUnsigned16Bits(i - pp)
        let degXSigmaP: Int64 = Utils.toUnsigned16Bits(degX + degSigmaP)
        let mask: Int64 = ((d | -d) & (degSigma - degXSigmaP)) >> 31
        degSigma ^= mask & (degXSigmaP ^ degSigma)
        if (i == (2 * delta - 1)) {
            break
        }
        pp ^= mask & (i ^ pp)
        dp ^= mask & (d ^ dp)
        var k = delta
        while (k > 0) {
            sigmaP[k] = (mask & sigmaDup[k - 1]) ^ (~mask & sigmaP[k - 1])
            k--
        }
        degSigmaP ^= mask & (degSigmaDup ^ degSigmaP)
        d = syndromes[i + 1]
        for (k in 0..= i + 1 && k <= delta) {
            d ^= GF.mul(sigma[k], syndromes[i + 1 - k])
        }
    }
    return degSigma
    }

    static public func computeZx(output: Array<Int64>, sigma: Array<Int64>, deg: Int64, syndromes: Array<Int64>, delta: Int64) {
    output[0] = 1
    output[1] = syndromes[0]
    {
            int mask = ~(deg - 1) >> 31;
            output[1] ^= mask & sigma[1];
        }
    for (i in 0..= delta) {
        let out_i: Int64 = sigma[i] ^ syndromes[i - 1]
        for (j in 0..i) {
            out_i ^= GF.mul(sigma[j], syndromes[i - j - 1])
        }
        let mask: Int64 = ~(deg - i) >> 31
        output[i] = mask & out_i
    }
    }

    static public func computeErrors(res: Array<Int64>, zx: Array<Int64>, errorCompactSet: Array<Int8>, delta: Int64, n1: Int64) {
    let betaSet: Array<Int64> = Array<Int64>(delta)
    let deltaCount1: Int64 = 0
    for (i in 0..n1) {
        let ecs_i: Int64 = errorCompactSet[i] & 0xFF
        let mask: Int64 = (ecs_i | -ecs_i) >> 31
        let mark: Int64 = 0
        for (j in 0..delta) {
            let iMask: Int64 = (((j ^ deltaCount1) - 1) >> 31) & mask
            betaSet[j] += iMask & expArrays[i]
            mark -= iMask
            // conditional +1
        }
        deltaCount1 += mark
    }
    let eSet: Array<Int64> = Array<Int64>(delta)
    for (i in 0..delta) {
        let inv: Int64 = GF.inv(betaSet[i])
        let temp1: Int64 = 0
        var j = delta
        while (j > 0) {
            temp1 = GF.mul(temp1 ^ zx[j], inv)
            --j
        }
        temp1 ^= 1
        let temp2: Int64 = 1
        for (j in 0..delta) {
            if (i != j)                {
                    temp2 ^= GF.mul3(temp2, inv, betaSet[j]) {
            }
        }
        let mask1: Int64 = (i - deltaCount1) >> 31
        eSet[i] = mask1 & GF.div(temp1, temp2)
    }
    let deltaCount2: Int64 = 0
    for (i in 0..n1) {
        let ecs_i: Int64 = errorCompactSet[i] & 0xFF
        let mask: Int64 = (ecs_i | -ecs_i) >> 31
        let mark: Int64 = 0
        for (j in 0..delta) {
            let iMask: Int64 = (((j ^ deltaCount2) - 1) >> 31) & mask
            res[i] += iMask & eSet[j]
            mark -= iMask
            // conditional +1
        }
        deltaCount2 += mark
    }
    }

}