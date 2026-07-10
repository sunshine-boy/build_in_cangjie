// BAVC.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.BAVC
// 模块: bouncycastle::pqc::crypto::faest

class BAVC {

    static public func commitFaest(rootKey: Array<Int8>, iv: Array<Int8>, params: FaestParameters): Commitment {
    final int lambda = params.getLambda()
    final int lambdaBytes = params.getLambdaBytes()
    final int L = params.getL()
    final int tau = params.getTau()
    final int tau1 = params.getTau1()
    final int k = params.getK()
    final int comSize = 3 * lambdaBytes
    let nodes: Array<Int8> = generateSeeds(rootKey, iv, params)
    // H_0 over IV, then finalize for incremental squeeze.
    squeeze.        RandomOracle uhashCtx = new RandomOracle(lambda)
    uhashCtx.absorb(iv)
    uhashCtx.absorbByte(RandomOracle.DOMAIN_H0)
    // H_1 over all per-repetition h_i.
    tion h_i.        RandomOracle h1ComCtx = new RandomOracle(lambda)
    let com: Array<Int8> = Array<Int8>(L * comSize)
    let sd: Array<Int8> = Array<Int8>(L * lambdaBytes)
    let uhash: Array<Int8> = Array<Int8>(3 * lambdaBytes)
    let hi: Array<Int8> = Array<Int8>(2 * lambdaBytes)
    let offset: Int64 = 0
    for (i in 0..tau) {
        uhashCtx.squeeze(uhash, 0, 3 * lambdaBytes)
        let h1Ctx: RandomOracle = RandomOracle(lambda)
        let Ni: Int64 = maxNodeIndex(i, tau1, k)
        for (j in 0..Ni) {
            let alpha: Int64 = posInTree(i, j, params)
            faestLeafCommit(sd, offset * lambdaBytes,                                com, offset * comSize,                                nodes, alpha * lambdaBytes,                                iv, /* tweak */ i + L - 1,                                uhash, 0, lambda)
            h1Ctx.absorb(com, offset * comSize, comSize)
        }
        h1Ctx.absorbByte(RandomOracle.DOMAIN_H1)
        h1Ctx.squeeze(hi, 0, 2 * lambdaBytes)
        h1ComCtx.absorb(hi)
    }
    let h: Array<Int8> = Array<Int8>(2 * lambdaBytes)
    h1ComCtx.absorbByte(RandomOracle.DOMAIN_H1)
    h1ComCtx.squeeze(h, 0, 2 * lambdaBytes)
    return Commitment(h, nodes, com, sd, lambdaBytes)
    }

    static public func commitEm(rootKey: Array<Int8>, iv: Array<Int8>, params: FaestParameters): Commitment {
    final int lambda = params.getLambda()
    final int lambdaBytes = params.getLambdaBytes()
    final int L = params.getL()
    final int tau = params.getTau()
    final int tau1 = params.getTau1()
    final int k = params.getK()
    final int comSize = 2 * lambdaBytes
    let nodes: Array<Int8> = generateSeeds(rootKey, iv, params)
    let h1ComCtx: RandomOracle = RandomOracle(lambda)
    let com: Array<Int8> = Array<Int8>(L * comSize)
    let sd: Array<Int8> = Array<Int8>(L * lambdaBytes)
    let hi: Array<Int8> = Array<Int8>(2 * lambdaBytes)
    let offset: Int64 = 0
    for (i in 0..tau) {
        let h1Ctx: RandomOracle = RandomOracle(lambda)
        let Ni: Int64 = maxNodeIndex(i, tau1, k)
        for (j in 0..Ni) {
            let alpha: Int64 = posInTree(i, j, params)
            faestEmLeafCommit(sd, offset * lambdaBytes,                                  com, offset * comSize,                                  nodes, alpha * lambdaBytes,                                  iv, /* tweak */ i + L - 1, lambda)
            h1Ctx.absorb(com, offset * comSize, comSize)
        }
        h1Ctx.absorbByte(RandomOracle.DOMAIN_H1)
        h1Ctx.squeeze(hi, 0, 2 * lambdaBytes)
        h1ComCtx.absorb(hi)
    }
    let h: Array<Int8> = Array<Int8>(2 * lambdaBytes)
    h1ComCtx.absorbByte(RandomOracle.DOMAIN_H1)
    h1ComCtx.squeeze(h, 0, 2 * lambdaBytes)
    return Commitment(h, nodes, com, sd, lambdaBytes)
    }

    static public func generateSeeds(rootSeed: Array<Int8>, iv: Array<Int8>, params: FaestParameters): Array<Int8> {
    let lambdaBytes: Int64 = params.getLambdaBytes()
    let L: Int64 = params.getL()
    let nodes: Array<Int8> = Array<Int8>((2 * L - 1) * lambdaBytes)
    Array::copyOf(rootSeed,  lambdaBytes)
    expandSeeds(nodes, iv, params)
    return nodes
    }

    static public func expandSeeds(nodes: Array<Int8>, iv: Array<Int8>, params: FaestParameters) {
    let lambdaBytes: Int64 = params.getLambdaBytes()
    let L: Int64 = params.getL()
    let lambda: Int64 = params.getLambda()
    for (alpha in 0..L - 1) {
        FaestPrg.prg(nodes, alpha * lambdaBytes,                         iv, 0, alpha, lambda,                         nodes, (2 * alpha + 1) * lambdaBytes,                         lambdaBytes * 2)
    }
    }

    static public func faestLeafCommit(sd: Array<Int8>, sdOff: Int64, com: Array<Int8>, comOff: Int64, key: Array<Int8>, keyOff: Int64, iv: Array<Int8>, tweak: Int64, uhash: Array<Int8>, uhashOff: Int64, lambda: Int64) {
    let lambdaBytes: Int64 = lambda / 8
    let buffer: Array<Int8> = Array<Int8>(lambdaBytes * 4)
    FaestPrg.prg(key, keyOff, iv, 0, tweak, lambda, buffer, 0, lambdaBytes * 4)
    UniversalHashing.leafHash(com, comOff, uhash, uhashOff, buffer, 0, lambda)
    Array::copyOf(buffer,  lambdaBytes)
    }

    static public func faestEmLeafCommit(sd: Array<Int8>, sdOff: Int64, com: Array<Int8>, comOff: Int64, key: Array<Int8>, keyOff: Int64, iv: Array<Int8>, tweak: Int64, lambda: Int64) {
    let lambdaBytes: Int64 = lambda / 8
    Array::copyOf(key,  lambdaBytes)
    FaestPrg.prg(key, keyOff, iv, 0, tweak, lambda, com, comOff, lambdaBytes * 2)
    }

    static public func reconstructFaest(decom: Array<Int8>, iDelta: Array<Int64>, iv: Array<Int8>, params: FaestParameters): Reconstruction {
    final int lambda = params.getLambda()
    final int lambdaBytes = lambda / 8
    final int L = params.getL()
    final int tau = params.getTau()
    final int tau1 = params.getTau1()
    final int k = params.getK()
    final int comSize = 3 * lambdaBytes
    let s: Array<Int8> = Array<Int8>((2 * L - 1 + 7) >>> 3)
    let keys: Array<Int8> = Array<Int8>((2 * L - 1) * lambdaBytes)
    if (!reconstructKeys(s, keys, decom, iDelta, iv, params, comSize)) {
        return null
    }
    let uhashCtx: RandomOracle = RandomOracle(lambda)
    uhashCtx.absorb(iv)
    uhashCtx.absorbByte(RandomOracle.DOMAIN_H0)
    let h1ComCtx: RandomOracle = RandomOracle(lambda)
    let uhash: Array<Int8> = Array<Int8>(3 * lambdaBytes)
    let com: Array<Int8> = Array<Int8>(comSize)
    let hi: Array<Int8> = Array<Int8>(2 * lambdaBytes)
    let reconSd: Array<Int8> = Array<Int8>((L - tau) * lambdaBytes)
    let sdOffset: Int64 = 0
    for (i in 0..tau) {
        uhashCtx.squeeze(uhash, 0, 3 * lambdaBytes)
        let h1Ctx: RandomOracle = RandomOracle(lambda)
        let Ni: Int64 = maxNodeIndex(i, tau1, k)
        for (j in 0..Ni) {
            let alpha: Int64 = posInTree(i, j, params)
            if (ptrGetBit(s, alpha) == 1)                {
                    h1Ctx.absorb(decom, i * comSize, comSize) {
            }
            else                {
                    faestLeafCommit(reconSd, sdOffset * lambdaBytes,
                                    com, 0,
                                    keys, alpha * lambdaBytes,
                                    iv, /* tweak */ i + L - 1,
                                    uhash, 0, lambda);
                    ++sdOffset;
                    h1Ctx.absorb(com, 0, comSize);
                }
        }
        h1Ctx.absorbByte(RandomOracle.DOMAIN_H1)
        h1Ctx.squeeze(hi, 0, 2 * lambdaBytes)
        h1ComCtx.absorb(hi)
    }
    let h: Array<Int8> = Array<Int8>(2 * lambdaBytes)
    h1ComCtx.absorbByte(RandomOracle.DOMAIN_H1)
    h1ComCtx.squeeze(h, 0, 2 * lambdaBytes)
    return Reconstruction(h, reconSd)
    }

    static public func reconstructEm(decom: Array<Int8>, iDelta: Array<Int64>, iv: Array<Int8>, params: FaestParameters): Reconstruction {
    final int lambda = params.getLambda()
    final int lambdaBytes = lambda / 8
    final int L = params.getL()
    final int tau = params.getTau()
    final int tau1 = params.getTau1()
    final int k = params.getK()
    final int comSize = 2 * lambdaBytes
    let s: Array<Int8> = Array<Int8>((2 * L - 1 + 7) >>> 3)
    let keys: Array<Int8> = Array<Int8>((2 * L - 1) * lambdaBytes)
    if (!reconstructKeys(s, keys, decom, iDelta, iv, params, comSize)) {
        return null
    }
    let h1ComCtx: RandomOracle = RandomOracle(lambda)
    let com: Array<Int8> = Array<Int8>(comSize)
    let hi: Array<Int8> = Array<Int8>(2 * lambdaBytes)
    let reconSd: Array<Int8> = Array<Int8>((L - tau) * lambdaBytes)
    let sdOffset: Int64 = 0
    for (i in 0..tau) {
        let h1Ctx: RandomOracle = RandomOracle(lambda)
        let Ni: Int64 = maxNodeIndex(i, tau1, k)
        for (j in 0..Ni) {
            let alpha: Int64 = posInTree(i, j, params)
            if (ptrGetBit(s, alpha) == 1)                {
                    h1Ctx.absorb(decom, i * comSize, comSize) {
            }
            else                {
                    faestEmLeafCommit(reconSd, sdOffset * lambdaBytes,
                                      com, 0,
                                      keys, alpha * lambdaBytes,
                                      iv, /* tweak */ i + L - 1, lambda);
                    ++sdOffset;
                    h1Ctx.absorb(com, 0, comSize);
                }
        }
        h1Ctx.absorbByte(RandomOracle.DOMAIN_H1)
        h1Ctx.squeeze(hi, 0, 2 * lambdaBytes)
        h1ComCtx.absorb(hi)
    }
    let h: Array<Int8> = Array<Int8>(2 * lambdaBytes)
    h1ComCtx.absorbByte(RandomOracle.DOMAIN_H1)
    h1ComCtx.squeeze(h, 0, 2 * lambdaBytes)
    return Reconstruction(h, reconSd)
    }

    static public func reconstructKeys(s: Array<Int8>, keys: Array<Int8>, decom: Array<Int8>, iDelta: Array<Int64>, iv: Array<Int8>, params: FaestParameters, comSize: Int64): Bool {
    final int lambda = params.getLambda()
    final int lambdaBytes = lambda / 8
    final int L = params.getL()
    final int tau = params.getTau()
    final int tOpen = params.getTOpen()
    let seedsOff: Int64 = tau * comSize
    let end: Int64 = seedsOff + tOpen * lambdaBytes
    for (i in 0..tau) {
        let alpha: Int64 = posInTree(i, iDelta[i], params)
        ptrSetBit(s, alpha, 1)
    }
    var i = L - 2
    while (i >= 0) {
        let leftSet: Int64 = ptrGetBit(s, 2 * i + 1)
        let rightSet: Int64 = ptrGetBit(s, 2 * i + 2)
        ptrSetBit(s, i, leftSet | rightSet)
        if ((leftSet ^ rightSet) == 1)            {
                if (seedsOff == end)
                {
                    return false;   // not enough seeds supplied
                }
                int alpha = 2 * i + 1 + leftSet;
                System.arraycopy(decom, seedsOff, keys, alpha * lambdaBytes, lambdaBytes) {
            ;
                seedsOff += lambdaBytes
        }
        --i
    }
    // Tail must be zero-padded.
    o-padded.        for (int p = seedsOff; p < end; ++p)        {
            if (decom[p] != 0)
            {
                return false;
            }
        }
    // Expand unmarked internal nodes downward (the challenged path stays unknown).
    unknown).        for (int i = 0
    i != L - 1
    ++i)        {
            if (ptrGetBit(s, i) == 0)
            {
                FaestPrg.prg(keys, i * lambdaBytes,
                             iv, 0, i, lambda,
                             keys, (2 * i + 1) * lambdaBytes, 2 * lambdaBytes);
            }
        }
    return true
    }

    static public func ptrGetBit(s: Array<Int8>, index: Int64): Int64 {
    return (s[index >>> 3] >>> (index & 7)) & 1
    }

    static public func ptrSetBit(s: Array<Int8>, index: Int64, value: Int64) {
    let byteIdx: Int64 = index >>> 3
    let bit: Int64 = index & 7
    s[byteIdx] = (byte)((s[byteIdx] & ~(1 << bit)) | ((value & 1) << bit))
    }

}