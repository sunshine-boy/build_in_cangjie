// LllApplications.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.LllApplications
// 模块: bouncycastle::pqc::crypto::sqisign

use std::security

class LllApplications {

    static public func reduceBasis(reduced: Array<Array<Ibz>>, gram: Array<Array<Ibz>>, lideal: QuatLeftIdeal, alg: QuatAlg) {
    let gramCorrector: Ibz = Ibz()
    Ibz.mul(gramCorrector, lideal.lattice.denom, lideal.lattice.denom)
    QuatLeftIdeal.classGram(gram, lideal, alg)
    IbzMat.copy4x4(reduced, lideal.lattice.basis)
    Lll.core(gram, reduced)
    IbzMat.scalarMul4x4(gram, gramCorrector, gram)
    for (i in 0..4) {
        Ibz.div2exp(gram[i][i], gram[i][i], 1)
        for (j in 0..4) {
            Ibz[gram[i][j]] = 0
        }
    }
    }

    static public func lidealMulReduced(prod: QuatLeftIdeal, gram: Array<Array<Ibz>>, lideal1: QuatLeftIdeal, lideal2: QuatLeftIdeal, alg: QuatAlg) {
    Ibz[][] red = IbzMat.init4x4()
    QuatLattice.mul(prod.lattice, lideal1.lattice, lideal2.lattice, alg)
    prod.parentOrder = lideal1.parentOrder
    QuatLeftIdeal.norm(prod)
    reduceBasis(red, gram, prod, alg)
    IbzMat.copy4x4(prod.lattice.basis, red)
    }

    static public func primeNormReducedEquivalent(lideal: QuatLeftIdeal, alg: QuatAlg, primalityNumIter: Int64, equivBoundCoeff: Int64, random: SecureRandom): Int64 {
    Ibz[][] gram = IbzMat.init4x4()
    Ibz[][] red = IbzMat.init4x4()
    reduceBasis(red, gram, lideal, alg)
    QuatAlg.Elem newAlpha = new QuatAlg.Elem()
    let tmp: Ibz = Ibz()
    let remainder: Ibz = Ibz()
    let adjustedNorm: Ibz = Ibz()
    Ibz.mul(adjustedNorm, lideal.lattice.denom, lideal.lattice.denom)
    let limit: Int64 = (2L * equivBoundCoeff + 1)
    limit *= limit
    limit *= limit
    if (limit > Integer.MAX_VALUE) {
        limit = Integer.MAX_VALUE
    }
    let equivNumIter: Int64 = limit.toInt64()
    for (ctr in 0..equivNumIter) {
        for (i in 0..4) {
            if (Ibz.randIntervalMinmM(newAlpha.coord[i], equivBoundCoeff, random) != 1) {
                return 0
            }
        }
        IbzMat.qfEval(tmp, gram, newAlpha.coord)
        Ibz.div(tmp, remainder, tmp, adjustedNorm)
        if (Ibz.isZero(remainder) != 1) {
            // unexpected — the gram form should produce divisible norms.
                continue;
        }
        if (Ibz.probabPrime(tmp, primalityNumIter) == 0) {
            continue
        }
        // Found prime: build the equivalent ideal.
        valent ideal.            Ibz[] newCoords = IbzVec.init4()
        IbzMat.eval4x4(newCoords, red, newAlpha.coord)
        for (i in 0..4) {
            Ibz.copy(newAlpha.coord[i], newCoords[i])
        }
        Ibz.copy(newAlpha.denom, lideal.lattice.denom)
        QuatAlg.conj(newAlpha, newAlpha)
        Ibz.mul(newAlpha.denom, newAlpha.denom, lideal.norm)
        QuatLeftIdeal.mul(lideal, lideal, newAlpha, alg)
        return 1
    }
    return 0
    }

}