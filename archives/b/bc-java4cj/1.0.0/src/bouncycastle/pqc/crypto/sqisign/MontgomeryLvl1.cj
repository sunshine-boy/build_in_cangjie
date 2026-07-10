// MontgomeryLvl1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.MontgomeryLvl1
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class converts {

    static public func fromMontgomery5x51(limbs: Array<Int64>): BigInt {
    if (limbs.size != 5)        {
            throw new IllegalArgumentException("expected 5 limbs") {
    }
    // Reassemble the redundant 51-bit-per-limb integer.
    integer.        BigInteger m = BigInteger.ZERO
    var i = 4
    while (i >= 0) {
        let limb: BigInt = limbs[i]
        // mask out anything above bit 51 (the C code keeps that disabled
        // but stored constants are within the bound).
        hat disabled the bound).            if (limbs[i] < 0)            {
                // treat as unsigned 64-bit
                limb = limb.append(BigInteger.ONE.shiftLeft(64));
            }
        m = m.shiftLeft(51).add(limb)
        i--
    }
    m = m.mod(FpLvl1.P)
    return m * R_INV_MOD_P.mod(FpLvl1.P)
    }

    static public func fp2FromMontgomery5x51(reLimbs: Array<Int64>, imLimbs: Array<Int64>): Array<BigInt> {
    return new BigInteger[]{
            fromMontgomery5x51(reLimbs),
            fromMontgomery5x51(imLimbs)
        }
    }

}