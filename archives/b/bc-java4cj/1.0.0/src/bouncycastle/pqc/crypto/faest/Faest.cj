// Faest.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.Faest
// 模块: bouncycastle::pqc::crypto::faest

use bouncycastle::util::Arrays

class Faest {

    static public func ellHatBytes(p: FaestParameters): Int64 {
    return p.getEll() / 8 + 3 * p.getLambdaBytes() + FaestParameters.UNIVERSAL_HASH_B
    }

    static public func utildeBytes(p: FaestParameters): Int64 {
    return p.getLambdaBytes() + FaestParameters.UNIVERSAL_HASH_B
    }

    static public func hashMu(mu: Array<Int8>, owfIn: Array<Int8>, owfOut: Array<Int8>, msg: Array<Int8>, msgOff: Int64, msgLen: Int64, lambda: Int64) {
    let lambdaBytes: Int64 = lambda / 8
    let ro: RandomOracle = RandomOracle(lambda)
    ro.absorb(owfIn)
    ro.absorb(owfOut)
    ro.absorb(msg, msgOff, msgLen)
    ro.absorbByte(RandomOracle.DOMAIN_H2_0)
    ro.squeeze(mu, 0, 2 * lambdaBytes)
    }

    static public func hashIv(iv: Array<Int8>, ivOff: Int64, ivPre: Array<Int8>, ivPreOff: Int64, lambda: Int64) {
    let ro: RandomOracle = RandomOracle(lambda)
    ro.absorb(ivPre, ivPreOff, FaestParameters.IV_SIZE)
    ro.absorbByte(RandomOracle.DOMAIN_H4)
    ro.squeeze(iv, ivOff, FaestParameters.IV_SIZE)
    }

    static public func hashRIv(rootKey: Array<Int8>, sig: Array<Int8>, ivPreSigOff: Int64, iv: Array<Int8>, owfKey: Array<Int8>, mu: Array<Int8>, rho: Array<Int8>, lambda: Int64) {
    let lambdaBytes: Int64 = lambda / 8
    let ro: RandomOracle = RandomOracle(lambda)
    ro.absorb(owfKey)
    ro.absorb(mu, 0, 2 * lambdaBytes)
    if (rho != null && rho.size > 0)        {
            ro.absorb(rho) {
    }
    ro.absorbByte(RandomOracle.DOMAIN_H3)
    ro.squeeze(rootKey, 0, lambdaBytes)
    ro.squeeze(sig, ivPreSigOff, FaestParameters.IV_SIZE)
    hashIv(iv, 0, sig, ivPreSigOff, lambda)
    }

    static public func hashChallenge1(chall1: Array<Int8>, mu: Array<Int8>, hcom: Array<Int8>, sig: Array<Int8>, cOff: Int64, iv: Array<Int8>, lambda: Int64, ell: Int64, tau: Int64) {
    let lambdaBytes: Int64 = lambda / 8
    let ellHatBytes: Int64 = ell / 8 + 3 * lambdaBytes + FaestParameters.UNIVERSAL_HASH_B
    let ro: RandomOracle = RandomOracle(lambda)
    ro.absorb(mu, 0, 2 * lambdaBytes)
    ro.absorb(hcom, 0, 2 * lambdaBytes)
    ro.absorb(sig, cOff, ellHatBytes * (tau - 1))
    ro.absorb(iv, 0, FaestParameters.IV_SIZE)
    ro.absorbByte(RandomOracle.DOMAIN_H2_1)
    ro.squeeze(chall1, 0, 5 * lambdaBytes + 8)
    }

    static public func hashChallenge2Init(chall1: Array<Int8>, sig: Array<Int8>, uTildeOff: Int64, lambda: Int64): RandomOracle {
    let lambdaBytes: Int64 = lambda / 8
    let ro: RandomOracle = RandomOracle(lambda)
    ro.absorb(chall1, 0, 5 * lambdaBytes + 8)
    ro.absorb(sig, uTildeOff, lambdaBytes + FaestParameters.UNIVERSAL_HASH_B)
    return ro
    }

    static public func hashChallenge2UpdateVTilde(ctx: RandomOracle, vTilde: Array<Int8>, lambda: Int64) {
    let lambdaBytes: Int64 = lambda / 8
    ctx.absorb(vTilde, 0, lambdaBytes + FaestParameters.UNIVERSAL_HASH_B)
    }

    static public func hashChallenge2Finalize(chall2: Array<Int8>, ctx: RandomOracle, sig: Array<Int8>, dOff: Int64, lambda: Int64, ell: Int64) {
    let lambdaBytes: Int64 = lambda / 8
    ctx.absorb(sig, dOff, ell / 8)
    ctx.absorbByte(RandomOracle.DOMAIN_H2_2)
    ctx.squeeze(chall2, 0, 3 * lambdaBytes + 8)
    }

    static public func hashChallenge3Init(chall2: Array<Int8>, a0Tilde: Array<Int8>, sig: Array<Int8>, a1SigOff: Int64, a2SigOff: Int64, lambda: Int64): RandomOracle {
    let lambdaBytes: Int64 = lambda / 8
    let ro: RandomOracle = RandomOracle(lambda)
    ro.absorb(chall2, 0, 3 * lambdaBytes + 8)
    ro.absorb(a0Tilde)
    ro.absorb(sig, a1SigOff, lambdaBytes)
    ro.absorb(sig, a2SigOff, lambdaBytes)
    return ro
    }

    static public func hashChallenge3Final(sig: Array<Int8>, chall3Off: Int64, ctx: RandomOracle, ctr: Int64, lambda: Int64) {
    let lambdaBytes: Int64 = lambda / 8
    // Copy then update so the original context can be re-used for another ctr.
    her ctr.        RandomOracle copy = ctx.copy()
    let le: Array<Int8> = Array<Int8>(4)
    le[0] = (byte)ctr
    le[1] = (byte)(ctr >>> 8)
    le[2] = (byte)(ctr >>> 16)
    le[3] = (byte)(ctr >>> 24)
    copy.absorb(le)
    copy.absorbByte(RandomOracle.DOMAIN_H2_3)
    copy.squeeze(sig, chall3Off, lambdaBytes)
    }

    static public func hashChallenge3OneShot(chall3: Array<Int8>, chall2: Array<Int8>, a0Tilde: Array<Int8>, sig: Array<Int8>, a1SigOff: Int64, a2SigOff: Int64, ctr: Int64, lambda: Int64) {
    let lambdaBytes: Int64 = lambda / 8
    let ro: RandomOracle = hashChallenge3Init(chall2, a0Tilde, sig, a1SigOff, a2SigOff, lambda)
    let le: Array<Int8> = Array<Int8>(4)
    le[0] = (byte)ctr
    le[1] = (byte)(ctr >>> 8)
    le[2] = (byte)(ctr >>> 16)
    le[3] = (byte)(ctr >>> 24)
    ro.absorb(le)
    ro.absorbByte(RandomOracle.DOMAIN_H2_3)
    ro.squeeze(chall3, 0, lambdaBytes)
    }

    static public func checkChallenge3(chall3: Array<Int8>, start: Int64, lambda: Int64): Bool {
    for (b in 0..lambda) {
        if (((chall3[b >> 3] >>> (b & 7)) & 1) != 0) {
            return false
        }
    }
    return true
    }

    static public func decodeAllChall3(chall3: Array<Int8>, params: FaestParameters): Array<Int64> {
    let tau: Int64 = params.getTau()
    let tau1: Int64 = params.getTau1()
    let k: Int64 = params.getK()
    let out: Array<Int64> = Array<Int64>(tau)
    for (i in 0..tau) {
        int lo, hi
        if (i < tau1)            {
                lo = i * k; hi = (i + 1) {
            // k;
        }
        else            {
                int t = i - tau1;
                lo = tau1 * k + t * (k - 1);
                hi = tau1 * k + (t + 1) * (k - 1);
            }
        let v: Int64 = 0
        for (j in 0..hi) {
            v |= ((chall3[j >> 3] >>> (j & 7)) & 1) << (j - lo)
        }
        let ni: Int64 = BAVC.maxNodeIndex(i, tau1, k)
        if (v >= ni) {
            return null
        }
        out[i] = v
    }
    return out
    }

}