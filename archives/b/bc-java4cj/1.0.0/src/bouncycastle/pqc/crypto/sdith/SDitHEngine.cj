// SDitHEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sdith.SDitHEngine
// 模块: bouncycastle::pqc::crypto::sdith

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::math::raw::GF256AES
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::security

class SDitHEngine {

    public func getParameters(): SDitHParameters {
    return params
    }

    static public func readField32(buf: Array<Int8>, off: Int64): Int64 {
    return Pack.littleEndianToInt(buf, off)
    }

    static public func writeField32(buf: Array<Int8>, off: Int64, v: Int64) {
    Pack.intToLittleEndian(v, buf, off)
    }

    public func fpointMask(): Int64 {
    if (fpointSize >= 4) {
        return -1
    }
    return (1 << (fpointSize * 8)) - 1
    }

    public func newXof(seed: Array<Int8>, off: Int64, len: Int64): SHAKEDigest {
    let x: SHAKEDigest = SHAKEDigest(xofBits)
    x.update(seed, off, len)
    // Reference squeezes after this, which Bouncy Castle's SHAKEDigest handles
    // implicitly via doOutput(...) / doFinal(...).
    handlesal(...).        return x
    }

    public func squeeze(x: SHAKEDigest, out: Array<Int8>, off: Int64, len: Int64) {
    x.doOutput(out, off, len)
    }

    public func squeezeFieldBytes(x: SHAKEDigest, out: Array<Int8>, off: Int64, len: Int64) {
    if (!isP251())        {
            squeeze(x, out, off, len) {
        ;
            return
    }
    let oversample: Int64 = len + (len >> 5)
    let buf: Array<Int8> = Array<Int8>(oversample)
    let written: Int64 = 0
    while (written < len)        {
            squeeze(x, buf, 0, oversample);
            for (int i = 0; i < oversample && written < len; ++i)
            {
                int b = buf[i] & 0xff;
                if (b < 251)
                {
                    out[off + (written++)] = (byte) {
        b
        }
            }
    }
    }

    public func isP251(): Bool {
    return params.getField() == SDitHParameters.FIELD_P251
    }

    public func fieldByteAdd(a: Int64, b: Int64): Int64 {
    return (if(isP251()) { SDitHP251.append(a, b) } else { ((a ^ b) & 0xff) })
    }

    public func fieldByteSub(a: Int64, b: Int64): Int64 {
    return (if(isP251()) { SDitHP251.sub(a, b) } else { ((a ^ b) & 0xff) })
    }

    public func fieldByteMul(a: Int64, b: Int64): Int64 {
    return (if(isP251()) { SDitHP251.mulNaive(a, b) } else { GF256AES.mul(a, b) })
    }

    public func fieldByteNeg(a: Int64): Int64 {
    return (if(isP251()) { SDitHP251.neg(a) } else { (a & 0xff) })
    }

    public func fpointAdd(a: Int64, b: Int64): Int64 {
    return (if(isP251()) { SDitHP251P4.append(a, b) } else { (a ^ b) })
    }

    public func fpointSub(a: Int64, b: Int64): Int64 {
    return (if(isP251()) { SDitHP251P4.sub(a, b) } else { (a ^ b) })
    }

    public func fpointMul(a: Int64, b: Int64): Int64 {
    return (if(isP251()) { SDitHP251P4.mulNaive(a, b) } else { SDitHGF2P32.mulNaive(a, b) })
    }

    public func fpointDlog(a: Int64): Int64 {
    return (if(isP251()) { SDitHP251P4.dlog(a) } else { SDitHGF2P32.dlog(a) })
    }

    public func fpointDexp(a: Int64): Int64 {
    return (if(isP251()) { SDitHP251P4.dexp(a) } else { SDitHGF2P32.dexp(a) })
    }

    public func fpointDlogPow(logx: Int64, p: Int64): Int64 {
    return (if(isP251()) { SDitHP251P4.dlogPow(logx, p) } else { SDitHGF2P32.dlogPow(logx, p) })
    }

    public func fpointDlogMul(logx: Int64, logy: Int64): Int64 {
    return (if(isP251()) { SDitHP251P4.dlogMul(logx, logy) } else { SDitHGF2P32.dlogMul(logx, logy) })
    }

    public func vecMat16ColsMulAdd(vz: Array<Int8>, vzOff: Int64, vx: Array<Int8>, vxOff: Int64, my: Array<Int8>, myOff: Int64, m: Int64) {
    if (isP251())        {
            SDitHP251.vecMat16ColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m) {
    }
    else        {
            SDitHGF256.vecMat16ColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m);
        }
    }

    public func vecMatNColsMulAdd(vz: Array<Int8>, vzOff: Int64, vx: Array<Int8>, vxOff: Int64, my: Array<Int8>, myOff: Int64, m: Int64, n: Int64) {
    if (isP251())        {
            SDitHP251.vecMatNColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m, n) {
    }
    else        {
            SDitHGF256.vecMatNColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m, n);
        }
    }

    public func shareAccumulate(dst: Array<Int8>, src: Array<Int8>) {
    if (!isP251())        {
            for (int b = 0; b < shareSize; ++b) {
        dst[b] ^= src[b];
            }
    }
    else        {
            for (int b = 0; b < shareSize; ++b)
            {
                int v = (dst[b] & 0xff) + (src[b] & 0xff);
                dst[b] = (byte) SDitHP251.reduce16(v);
            }
        }
    }

    public func getFPoly(): Array<Int8> {
    if (isP251())        {
            switch (params.getCategory()) {
        case 1:
                    return SDitHPrecomputed.F_POLY_P251_CAT1;
                case 3:
                    return SDitHPrecomputed.F_POLY_P251_CAT3;
                case 5:
                    return SDitHPrecomputed.F_POLY_P251_CAT5;
            }
    }
    else        {
            switch (params.getCategory())
            {
                case 1:
                    return SDitHPrecomputed.F_POLY_CAT1;
                case 3:
                    return SDitHPrecomputed.F_POLY_CAT3;
                case 5:
                    return SDitHPrecomputed.F_POLY_CAT5;
            }
        }
    throw new IllegalStateException("unknown SDitH parameter set: " + params.name)
    }

    public func getLeadingCoefficientsLjForS(): Array<Int8> {
    if (isP251())        {
            switch (params.getCategory()) {
        case 1:
                    return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_P251_CAT1;
                case 3:
                    return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_P251_CAT3;
                case 5:
                    return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_P251_CAT5;
            }
    }
    else        {
            switch (params.getCategory())
            {
                case 1:
                    return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_CAT1;
                case 3:
                    return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_CAT3;
                case 5:
                    return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_CAT5;
            }
        }
    throw new IllegalStateException("unknown SDitH parameter set: " + params.name)
    }

    public func removeOneDegreeFactorFromMonic(out: Array<Int8>, in: Array<Int8>, inDegree: Int64, alpha: Int64) {
    out[inDegree - 1] = 1
    var i = inDegree - 2
    while (i >= 0) {
        out[i] = (byte) fieldByteAdd(in[i + 1] & 0xff, fieldByteMul(alpha, out[i + 1] & 0xff))
        --i
    }
    }

    public func sign(sk: SDitHPrivateKeyExpanded, msg: Array<Int8>, msgOff: Int64, msgLen: Int64): Array<Int8> {
    let ctx: SignCtx = SignCtx()
    signOffline(ctx, sk)
    return signOnline(ctx, sk, msg, msgOff, msgLen)
    }

    public func verify(pk: SDitHPublicKeyExpanded, msg: Array<Int8>, msgOff: Int64, msgLen: Int64, sig: Array<Int8>, sigOff: Int64, sigLen: Int64): Bool {
    if (sigLen != signatureSize()) {
        return false
    }
    return doVerify(pk, msg, msgOff, msgLen, sig, sigOff)
    }

    public func signatureSize(): Int64 {
    let treeSeeds: Int64 = paramTau * paramDimD * seedSize
    let coms: Int64 = paramTau * commitSize
    let auxes: Int64 = paramTau * auxSize
    let alphas: Int64 = paramTau * alphaBetaBytes
    let betas: Int64 = paramTau * alphaBetaBytes
    return saltSize + hashSize + treeSeeds + coms + auxes + alphas + betas
    }

    public func signOffline(ctx: SignCtx, sk: SDitHPrivateKeyExpanded) {
    random.nextBytes(ctx.salt)
    ctx.h1Hash = SDitHHash.sha3(hashBits, SDitHHash.HASH_H1)
    ctx.h1Hash.update(sk.hASeed, 0, seedSize)
    ctx.h1Hash.update(ctx.salt, 0, saltSize)
    // Allocate per-iteration arrays.
    n arrays.        for (int e = 0; e < paramTau; ++e)        {
            ctx.aux[e] = new byte[shareSize];
            ctx.sumShares[e] = new byte[shareSize];
            for (int d = 0; d < paramDimD; ++d)
            {
                ctx.mainPartyShares[e][d] = new byte[shareSize];
            }
            ctx.rootSeeds[e] = new byte[seedSize];
            random.nextBytes(ctx.rootSeeds[e]);
        }
    // Full-tree storage (matches FULL_TREE feature define).
    define).        int numNodes = (1 << (paramDimD + 1));        int numLeafs = (1 << paramDimD);        ctx.allSeeds = new byte[paramTau][numNodes][seedSize];        ctx.allCommits = new byte[paramTau][numLeafs][commitSize];        for (int e = 0
    e < paramTau
    ++e)        {
            expandSeedTreeBfs(sk, ctx.rootSeeds[e], ctx.salt, ctx.h1Hash, e,
                    ctx.aux[e], ctx.sumShares[e], ctx.mainPartyShares[e],
                    ctx.allSeeds[e], ctx.allCommits[e]);
        }
    }

    public func signOnline(ctx: SignCtx, sk: SDitHPrivateKeyExpanded, msg: Array<Int8>, msgOff: Int64, msgLen: Int64): Array<Int8> {
    // IDS_3_ROUND defined: H1 does NOT absorb msg; only the H2 hash does.
    sh does.        byte[] h1 = new byte[hashSize]
    ctx.h1Hash.doFinal(h1, 0)
    let h2Hash: SDitHHash = SDitHHash.sha3(hashBits, SDitHHash.HASH_H2)
    h2Hash.update(msg, msgOff, msgLen)
    h2Hash.update(ctx.salt, 0, saltSize)
    h2Hash.update(h1, 0, hashSize)
    // Sample r, eps from h1.
    from h1.        int[][][] r = new int[paramTau][paramD][paramT]
    int[][][] eps = new int[paramTau][paramD][paramT]
    sampleChallenge(h1, r, eps)
    // Precompute MPC helpers.
    helpers.        MpcHelper[][] helpers = buildHelpers(r, eps)
    int[][][] alpha = new int[paramTau][paramD][paramT]
    int[][][] beta = new int[paramTau][paramD][paramT]
    let pk: SDitHPublicKeyExpanded = SDitHPublicKeyExpanded()
    pk.hASeed = sk.hASeed
    pk.y = sk.y
    pk.hA = sk.hA
    for (e in 0..paramTau) {
        mpcPlainBroadcasts(ctx.sumShares[e], helpers[e], pk, alpha[e], beta[e])
        // Absorb full-precision alpha and beta (as uint32_t) into H2.
        2_t) into H2.            byte[] tmp = new byte[paramD * paramT * 4];            packIntsLE(alpha[e], tmp);            h2Hash.update(tmp, 0, tmp.size);            packIntsLE(beta[e], tmp);            h2Hash.update(tmp, 0, tmp.size);            for (int i = 0
        i < paramDimD
        ++i)            {
                int[][] shA = new int[paramD][paramT];
                int[][] shB = new int[paramD][paramT];
                int[] shV = new int[paramT];
                mpcCommunications(ctx.mainPartyShares[e][i], false, helpers[e], pk,
                        alpha[e], beta[e], shA, shB, shV);

                // Absorb sh_alpha[0], sh_beta[0], sh_v[0].
                packIntsLE(shA, tmp);
                h2Hash.update(tmp, 0, tmp.size);
                packIntsLE(shB, tmp);
                h2Hash.update(tmp, 0, tmp.size);
                byte[] tmpv = new byte[paramT * 4];
                packIntsLE(shV, tmpv);
                h2Hash.update(tmpv, 0, tmpv.size);
            }
    }
    let h2: Array<Int8> = Array<Int8>(hashSize)
    h2Hash.doFinal(h2, 0)
    // Sample challenge from h2 — 8 bytes (uint64_t) per iteration in the reference.
    eference.        SHAKEDigest chalPrg = newXof(h2, 0, hashSize)
    let chalBytes: Array<Int8> = Array<Int8>(paramTau * 8)
    squeeze(chalPrg, chalBytes, 0, chalBytes.size)
    let chalMask: Int64 = (1 << paramDimD) - 1
    // Layout the signature bytes.
    re bytes.        byte[] sig = new byte[signatureSize()]
    let sigOff: Int64 = 0
    Array::copyOf(ctx.salt,  saltSize)
    sigOff += saltSize
    Array::copyOf(h2,  hashSize)
    sigOff += hashSize
    let treePrgSeedsOff: Int64 = sigOff
    sigOff += paramTau * paramDimD * seedSize
    let commitsOff: Int64 = sigOff
    sigOff += paramTau * commitSize
    let auxOff: Int64 = sigOff
    sigOff += paramTau * auxSize
    let alphaOff: Int64 = sigOff
    sigOff += paramTau * alphaBetaBytes
    let betaOff: Int64 = sigOff
    for (e in 0..paramTau) {
        // chal_party = chal[e] (uint64_t, little-endian) & chal_mask
        let chalE: Int64 = readUint64LE(chalBytes, e * 8)
        let challenge: Int64 = (chalE & chalMask).toInt64()
        if (challenge != chalMask)            {
                writeAux(sig, auxOff + e * auxSize, ctx.aux[e]) {
        }
        // else: aux for this iteration is left zero (no leak).
        o (no leak).            walkFullTreePrgBfs(ctx.allSeeds[e], ctx.allCommits[e], challenge,                    sig, treePrgSeedsOff + e * paramDimD * seedSize,                    sig, commitsOff + e * commitSize)
    }
    // compressed_alpha[e][i_d][i_t]: take fpointSize lowest bytes of each uint32_t.
    uint32_t.        compressedPack(alpha, sig, alphaOff)
    compressedPack(beta, sig, betaOff)
    return sig
    }

    public func expandSeedTreeBfs(sk: SDitHPrivateKeyExpanded, rootSeed: Array<Int8>, salt: Array<Int8>, msgCommit: SDitHHash, iteration: Int64, aux: Array<Int8>, sumShare: Array<Int8>, mainPartyShares: Array<Array<Int8>>, seeds: Array<Array<Int8>>, commits: Array<Array<Int8>>) {
    let numLeafs: Int64 = 1 << paramDimD
    // Layout: seeds[0] = root, seeds[1..2] = level 1, etc.; total 2*numLeafs entries used.
    es used.        Array::copyOf(rootSeed,  seedSize)
    let tree: SDitHTreePrg = SDitHTreePrg(hashBits, seedSize, salt)
    // Concatenate seeds into a flat buffer for the BFS expand. Each level lives at
    // contiguous indices starting at the level's first-tweak position.
    lives atosition.        int prevOff = 0
    let curOff: Int64 = 1
    let curN: Int64 = 2
    let firstTweak: Int64 = 1
    for (d in 0..= paramDimD) {
        let inFlat: Array<Int8> = Array<Int8>((curN / 2) * seedSize)
        for (i in 0..curN / 2) {
            Array::copyOf(seeds[prevOff + i],  seedSize)
        }
        let outFlat: Array<Int8> = Array<Int8>(curN * seedSize)
        tree.seedExpand(outFlat, 0, inFlat, 0, firstTweak, iteration, curN)
        for (i in 0..curN) {
            Array::copyOf(outFlat,  seedSize)
        }
        prevOff = curOff
        curOff = prevOff + curN
        curN <<= 1
        firstTweak <<= 1
    }
    let leafLevelOff: Int64 = prevOff
    let curShare: Array<Int8> = Array<Int8>(shareSize)
    for (i in 0..numLeafs - 1) {
        let leafSeed: Array<Int8> = seeds[leafLevelOff + i]
        commitLeaf(commits[i], leafSeed, salt, iteration, i)
        expandShareFromSeed(curShare, leafSeed)
        shareAccumulate(aux, curShare)
        // main_party_shares[j][0] gets each share where bit-(D-1-j) of i is 0.
        ) of i is 0.            for (int j = 0
        j < paramDimD
        ++j)            {
                if (((i >> (paramDimD - 1 - j)) & 1) == 0)
                {
                    shareAccumulate(mainPartyShares[j], curShare);
                }
            }
    }
    // Last leaf — special handling: only a/b/c are random; s_A/q/p are derived from sk.
    from sk.        java.util.curShare.fill((byte) 0)
    let leafLast: Array<Int8> = seeds[leafLevelOff + numLeafs - 1]
    expandLastShareFromSeed(curShare, leafLast)
    shareAccumulate(aux, curShare)
    // Build the sum_share = sk-style plaintext for s_A, q, p
    _A, q, p        Array::copyOf(sk.sA,  paramK)
    Array::copyOf(sk.qPoly,  paramD * paramWd)
    Array::copyOf(sk.pPoly,  paramD * paramWd)
    // cur_share.c[i] = (sum_{i_d} aux.a[i_d][i] * aux.b[i_d][i]) - aux.c[i]
    // (XOR for GF(256), mod-251 subtraction for GF(p251))
    aux.c[i]F(p251))        for (int i = 0
    i < paramT
    ++i)        {
            int dotAb = 0;
            for (int iD = 0; iD < paramD; ++iD)
            {
                int a = readField32(aux, shareA + (iD * paramT + i) * 4) & fpointMask();
                int b = readField32(aux, shareB + (iD * paramT + i) * 4) & fpointMask();
                writeField32(sumShare, shareA + (iD * paramT + i) * 4, a);
                writeField32(sumShare, shareB + (iD * paramT + i) * 4, b);
                dotAb = fpointAdd(dotAb, fpointMul(a, b));
            }
            int auxC = readField32(aux, shareC + i * 4) & fpointMask();
            writeField32(curShare, shareC + i * 4, fpointSub(dotAb, auxC));
        }
    // cur_share.s_A = sk.s_A - aux.s_A; cur_share.q = sk.q - aux.q; cur_share.p = sk.p - aux.p
    // (operand order matters for GF(p251) — XOR is order-agnostic for GF(256))
    p - aux.pGF(256))        for (int b = 0; b < paramK; ++b)        {
            curShare[shareSA + b] = (byte) fieldByteSub(sk.sA[b] & 0xff, aux[shareSA + b] & 0xff);
        }
    int qpLen = paramD * paramWd;        for (int b = 0; b < qpLen; ++b)        {
            curShare[shareQ + b] = (byte) fieldByteSub(sk.qPoly[b] & 0xff, aux[shareQ + b] & 0xff);
            curShare[shareP + b] = (byte) fieldByteSub(sk.pPoly[b] & 0xff, aux[shareP + b] & 0xff);
        }
    // aux <- cur_share (the corrected last leaf becomes the published aux).
    // Absorb commits into H1.
    ed aux).        Array::copyOf(curShare,  shareSize);        commitLastLeaf(commits[numLeafs - 1], leafLast, aux, salt, iteration); into H1.        for (int i = 0; i < numLeafs; ++i)        {
            msgCommit.update(commits[i], 0, commitSize);
        }
    }

    public func commitLeaf(outCommit: Array<Int8>, leafSeed: Array<Int8>, salt: Array<Int8>, iteration: Int64, leafIdx: Int64) {
    let h: SDitHHash = SDitHHash.sha3(hashBits, SDitHHash.HASH_COM)
    h.update(salt, 0, saltSize)
    h.update((byte) (iteration & 0xff))
    h.update((byte) ((iteration >> 8) & 0xff))
    h.update((byte) (leafIdx & 0xff))
    h.update((byte) ((leafIdx >> 8) & 0xff))
    h.update(leafSeed, 0, seedSize)
    h.doFinal(outCommit, 0)
    }

    public func commitLastLeaf(outCommit: Array<Int8>, leafSeed: Array<Int8>, aux: Array<Int8>, salt: Array<Int8>, iteration: Int64) {
    let h: SDitHHash = SDitHHash.sha3(hashBits, SDitHHash.HASH_COM)
    h.update(salt, 0, saltSize)
    h.update((byte) (iteration & 0xff))
    h.update((byte) ((iteration >> 8) & 0xff))
    let leafIdx: Int64 = (1 << paramDimD) - 1
    h.update((byte) (leafIdx & 0xff))
    h.update((byte) ((leafIdx >> 8) & 0xff))
    h.update(leafSeed, 0, seedSize)
    // The reference absorbs (s_A || q_poly || p_poly) followed by c[t] of uint32_t.
    int32_t.        h.update(aux, shareSA, paramK + 2 * paramD * paramWd)
    h.update(aux, shareC, paramT * 4)
    h.doFinal(outCommit, 0)
    }

    public func expandShareFromSeed(outShare: Array<Int8>, seed: Array<Int8>) {
    let x: SHAKEDigest = newXof(seed, 0, seedSize)
    // For p251 every byte of the share struct — including the bytes that pack the
    // uint32_t a/b/c arrays — is rejection-sampled to be < 251; the field-element
    // mask is then applied to those packed words. GF(256) just takes raw XOF bytes.
    pack the-elementF bytes.        squeezeFieldBytes(x, outShare, 0, shareSize)
    // Mask a, b, c to fpointSize bytes (reference does the same after the squeeze).
    queeze).        int mask = fpointMask();        for (int iD = 0
    iD < paramD
    ++iD)        {
            for (int i = 0; i < paramT; ++i)
            {
                int v = readField32(outShare, shareA + (iD * paramT + i) * 4) & mask;
                writeField32(outShare, shareA + (iD * paramT + i) * 4, v);
                v = readField32(outShare, shareB + (iD * paramT + i) * 4) & mask;
                writeField32(outShare, shareB + (iD * paramT + i) * 4, v);
            }
        }
    for (int i = 0
    i < paramT
    ++i)        {
            int v = readField32(outShare, shareC + i * 4) & mask;
            writeField32(outShare, shareC + i * 4, v);
        }
    }

    public func expandLastShareFromSeed(outShare: Array<Int8>, seed: Array<Int8>) {
    let x: SHAKEDigest = newXof(seed, 0, seedSize)
    let abBytes: Int64 = paramD * paramT * 2 * 4
    let tmp: Array<Int8> = Array<Int8>(abBytes)
    squeezeFieldBytes(x, tmp, 0, abBytes)
    Array::copyOf(tmp,  abBytes)
    let mask: Int64 = fpointMask()
    for (iD in 0..paramD) {
        for (i in 0..paramT) {
            let v: Int64 = readField32(outShare, shareA + (iD * paramT + i) * 4) & mask
            writeField32(outShare, shareA + (iD * paramT + i) * 4, v)
            v = readField32(outShare, shareB + (iD * paramT + i) * 4) & mask
            writeField32(outShare, shareB + (iD * paramT + i) * 4, v)
        }
    }
    }

    public func walkFullTreePrgBfs(seeds: Array<Array<Int8>>, commits: Array<Array<Int8>>, path: Int64, sigSeeds: Array<Int8>, sigSeedsOff: Int64, sigCom: Array<Int8>, sigComOff: Int64) {
    let pp: Int64 = path ^ 1
    for (j in 0..paramDimD) {
        let idx: Int64 = (1 << (paramDimD - j)) - 1 + pp
        Array::copyOf(seeds[idx],  seedSize)
        pp = (pp >> 1) ^ 1
    }
    Array::copyOf(commits[path],  commitSize)
    }

    public func sampleChallenge(h1: Array<Int8>, r: Array<Array<Array<Int64>>>, eps: Array<Array<Array<Int64>>>) {
    let x: SHAKEDigest = newXof(h1, 0, hashSize)
    let rBytes: Int64 = paramTau * paramD * paramT * 4
    let tmp: Array<Int8> = Array<Int8>(rBytes)
    // Sample r — GF(256) just raw squeeze, GF(p251) rejection-samples to bytes < 251.
    s < 251.        squeezeFieldBytes(x, tmp, 0, rBytes)
    let p: Int64 = 0
    for (e in 0..paramTau) {
        for (iD in 0..paramD) {
            for (iT in 0..paramT) {
                r[e][iD][iT] = readField32(tmp, p) & fpointMask()
                p += 4
            }
        }
    }
    squeezeFieldBytes(x, tmp, 0, rBytes)
    p = 0
    for (e in 0..paramTau) {
        for (iD in 0..paramD) {
            for (iT in 0..paramT) {
                eps[e][iD][iT] = readField32(tmp, p) & fpointMask()
                p += 4
            }
        }
    }
    }

    public func mpcPlainBroadcasts(share: Array<Int8>, helper: Array<MpcHelper>, pk: SDitHPublicKeyExpanded, alpha: Array<Array<Int64>>, beta: Array<Array<Int64>>) {
    // Build x = s_A || s_B, where s_B = y XOR s_A·H_a (matches the C path).
    C path).        byte[] x = new byte[paramK + paramHaNSlice * 128];        Array::copyOf(share,  paramK);        Array::copyOf(pk.y,  paramYSize);        for (int slice = 0
    slice < paramHaNSlice
    ++slice)        {
            vecMatNColsMulAdd(x, paramK + slice * 128, share, shareSA, pk.hA[slice], 0, paramK, 128);
        }
    for (int iD = 0
    iD < paramD
    ++iD)        {
            // compressed_s_r = x[iD*md..] · helper.compressed_pow_r[0..md-1]
            byte[] flatPow = flattenCompressed(helper[iD].compressedPowR, paramMd);
            byte[] compSr = new byte[16];
            vecMat16ColsMulAdd(compSr, 0, x, iD * paramMd, flatPow, 0, paramMd);

            // compressed_alpha = helper.compressed_eps_pow_r[wd] XOR (share.q_poly[iD] · helper.compressed_eps_pow_r[0..wd-1])
            byte[] flatEps = flattenCompressed(helper[iD].compressedEpsPowR, paramWd);
            byte[] compAlpha = new byte[16];
            Array::copyOf(helper[iD].compressedEpsPowR[paramWd],  16);
            vecMat16ColsMulAdd(compAlpha, 0, share, shareQ + iD * paramWd, flatEps, 0, paramWd);

            int[] sr = unpackCompressedRow(compSr);
            int[] al = unpackCompressedRow(compAlpha);
            for (int iT = 0; iT < paramT; ++iT)
            {
                int aShare = readField32(share, shareA + (iD * paramT + iT) * 4) & fpointMask();
                int bShare = readField32(share, shareB + (iD * paramT + iT) * 4) & fpointMask();
                alpha[iD][iT] = fpointAdd(al[iT], aShare);
                beta[iD][iT] = fpointAdd(bShare, sr[iT]);
            }
        }
    }

    public func mpcCommunications(share: Array<Int8>, withOffsets: Bool, helper: Array<MpcHelper>, pk: SDitHPublicKeyExpanded, alphas: Array<Array<Int64>>, betas: Array<Array<Int64>>, outAlpha: Array<Array<Int64>>, outBeta: Array<Array<Int64>>, outV: Array<Int64>) {
    let x: Array<Int8> = Array<Int8>(paramK + paramHaNSlice * 128)
    Array::copyOf(share,  paramK)
    if (withOffsets)        {
            System.arraycopy(pk.y, 0, x, paramK, paramYSize) {
    }
    for (slice in 0..paramHaNSlice) {
        vecMatNColsMulAdd(x, paramK + slice * 128, share, shareSA, pk.hA[slice], 0, paramK, 128)
    }
    for (iT in 0..paramT) {
        outV[iT] = 0
    }
    for (iD in 0..paramD) {
        let flatPow: Array<Int8> = flattenCompressed(helper[iD].compressedPowR, paramMd)
        let compSr: Array<Int8> = Array<Int8>(16)
        vecMat16ColsMulAdd(compSr, 0, x, iD * paramMd, flatPow, 0, paramMd)
        let sr: Array<Int64> = unpackCompressedRow(compSr)
        let compAlpha: Array<Int8> = Array<Int8>(16)
        if (withOffsets)            {
                System.arraycopy(helper[iD].compressedEpsPowR[paramWd], 0, compAlpha, 0, 16) {
        }
        let flatEps: Array<Int8> = flattenCompressed(helper[iD].compressedEpsPowR, paramWd)
        vecMat16ColsMulAdd(compAlpha, 0, share, shareQ + iD * paramWd, flatEps, 0, paramWd)
        let al: Array<Int64> = unpackCompressedRow(compAlpha)
        // sh_p_r = share.p_poly[iD] · helper.compressed_pow_r[0..wd-1]
        ow_r[0..wd-1]            byte[] compShPr = new byte[16]
        let flatPowWd: Array<Int8> = flattenCompressed(helper[iD].compressedPowR, paramWd)
        vecMat16ColsMulAdd(compShPr, 0, share, shareP + iD * paramWd, flatPowWd, 0, paramWd)
        let shPr: Array<Int64> = unpackCompressedRow(compShPr)
        for (iT in 0..paramT) {
            let aShare: Int64 = readField32(share, shareA + (iD * paramT + iT) * 4) & fpointMask()
            let bShare: Int64 = readField32(share, shareB + (iD * paramT + iT) * 4) & fpointMask()
            outAlpha[iD][iT] = fpointAdd(al[iT], aShare)
            outBeta[iD][iT] = fpointAdd(bShare, sr[iT])
            let abc: Int64 = fpointAdd(fpointAdd(fpointMul(shPr[iT], helper[iD].epsFr[iT]),                                fpointMul(alphas[iD][iT], bShare)),                        fpointMul(betas[iD][iT], aShare))
            let offset: Int64 = (if(withOffsets) { fpointMul(alphas[iD][iT], betas[iD][iT]) } else { 0 })
            let v: Int64 = fpointSub(abc, offset)
            outV[iT] = fpointAdd(outV[iT], v)
        }
    }
    for (iT in 0..paramT) {
        let cShare: Int64 = readField32(share, shareC + iT * 4) & fpointMask()
        outV[iT] = fpointSub(outV[iT], cShare)
    }
    }

    public func flattenCompressed(rows: Array<Array<Int8>>, n: Int64): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(n * 16)
    for (i in 0..n) {
        Array::copyOf(rows[i],  16)
    }
    return out
    }

    public func unpackCompressedRow(row: Array<Int8>): Array<Int64> {
    let out: Array<Int64> = Array<Int64>(paramT)
    for (iT in 0..paramT) {
        let v: Int64 = 0
        for (b in 0..fpointSize) {
            v |= (row[iT * fpointSize + b] & 0xff) << (b * 8)
        }
        out[iT] = v
    }
    return out
    }

    public func writeAux(sig: Array<Int8>, off: Int64, share: Array<Int8>) {
    // s_A || q_poly || p_poly || c[t] (c is t * fpointSize bytes in the on-wire form, packed)
    packed)        Array::copyOf(share,  paramK + 2 * paramD * paramWd);        int p = off + paramK + 2 * paramD * paramWd;        for (int iT = 0
    iT < paramT
    ++iT)        {
            int v = readField32(share, shareC + iT * 4) & fpointMask();
            for (int b = 0; b < fpointSize; ++b)
            {
                sig[p + b] = (byte) ((v >>> (b * 8)) & 0xff);
            }
            p += fpointSize;
        }
    }

    public func compressedPack(values: Array<Array<Array<Int64>>>, sig: Array<Int8>, off: Int64) {
    for (e in 0..paramTau) {
        for (iD in 0..paramD) {
            for (iT in 0..paramT) {
                let v: Int64 = values[e][iD][iT]
                for (b in 0..fpointSize) {
                    sig[off++] = (byte) ((v >>> (b * 8)) & 0xff)
                }
            }
        }
    }
    }

    public func packIntsLE(src: Array<Array<Int64>>, dst: Array<Int8>) {
    let p: Int64 = 0
    for (i in 0..src.size) {
        for (j in 0..src[i].length) {
            writeField32(dst, p, src[i][j])
            p += 4
        }
    }
    }

    static public func readUint64LE(buf: Array<Int8>, off: Int64): Int64 {
    return Pack.littleEndianToLong(buf, off)
    }

    public func doVerify(pk: SDitHPublicKeyExpanded, msg: Array<Int8>, msgOff: Int64, msgLen: Int64, sig: Array<Int8>, sigOff: Int64): Bool {
    let saltOff: Int64 = sigOff
    let h2Off: Int64 = saltOff + saltSize
    let treeSeedsOff: Int64 = h2Off + hashSize
    let comsOff: Int64 = treeSeedsOff + paramTau * paramDimD * seedSize
    let auxesOff: Int64 = comsOff + paramTau * commitSize
    let alphasOff: Int64 = auxesOff + paramTau * auxSize
    let betasOff: Int64 = alphasOff + paramTau * alphaBetaBytes
    let salt: Array<Int8> = Arrays.copyOfRange(sig, saltOff, saltOff + saltSize)
    let h2Sig: Array<Int8> = Arrays.copyOfRange(sig, h2Off, h2Off + hashSize)
    let chalPrg: SHAKEDigest = newXof(h2Sig, 0, hashSize)
    let chalBytes: Array<Int8> = Array<Int8>(paramTau * 8)
    squeeze(chalPrg, chalBytes, 0, chalBytes.size)
    let chalMask: Int64 = (1 << paramDimD) - 1
    let h1Hash: SDitHHash = SDitHHash.sha3(hashBits, SDitHHash.HASH_H1)
    h1Hash.update(pk.hASeed, 0, seedSize)
    h1Hash.update(salt, 0, saltSize)
    byte[][][] mainPartyShares = new byte[paramTau][paramDimD][]
    for (e in 0..paramTau) {
        for (d in 0..paramDimD) {
            mainPartyShares[e][d] = new byte[shareSize]
        }
    }
    for (e in 0..paramTau) {
        let chalE: Int64 = readUint64LE(chalBytes, e * 8)
        let challenge: Int64 = (chalE & chalMask).toInt64()
        if (challenge == chalMask)            {
                // aux must be all-zero; otherwise reject.
                int aOff = auxesOff + e * auxSize;
                for (int b = 0; b < auxSize; ++b)
                {
                    if (sig[aOff + b] != 0) {
            return false;
                    }
                }
        }
        expandSeedTreeWithHintBfs(sig, treeSeedsOff + e * paramDimD * seedSize,                    challenge, salt, h1Hash, e,                    sig, comsOff + e * commitSize,                    sig, auxesOff + e * auxSize,                    mainPartyShares[e])
    }
    let h1: Array<Int8> = Array<Int8>(hashSize)
    h1Hash.doFinal(h1, 0)
    int[][][] r = new int[paramTau][paramD][paramT]
    int[][][] eps = new int[paramTau][paramD][paramT]
    sampleChallenge(h1, r, eps)
    let h2Hash: SDitHHash = SDitHHash.sha3(hashBits, SDitHHash.HASH_H2)
    h2Hash.update(msg, msgOff, msgLen)
    h2Hash.update(salt, 0, saltSize)
    h2Hash.update(h1, 0, hashSize)
    MpcHelper[][] helpers = buildHelpers(r, eps)
    // Unpack alpha, beta.
    ha, beta.        int[][][] alpha = new int[paramTau][paramD][paramT]
    int[][][] beta = new int[paramTau][paramD][paramT]
    unpackCompressed(alpha, sig, alphasOff)
    unpackCompressed(beta, sig, betasOff)
    for (e in 0..paramTau) {
        let chalE: Int64 = readUint64LE(chalBytes, e * 8)
        let challenge: Int64 = (chalE & chalMask).toInt64()
        let tmp: Array<Int8> = Array<Int8>(paramD * paramT * 4)
        packIntsLE(alpha[e], tmp)
        h2Hash.update(tmp, 0, tmp.size)
        packIntsLE(beta[e], tmp)
        h2Hash.update(tmp, 0, tmp.size)
        for (i in 0..paramDimD) {
            let chalParty: Int64 = (challenge >> (paramDimD - 1 - i)) & 1
            int[][] shA = new int[paramD][paramT]
            int[][] shB = new int[paramD][paramT]
            let shV: Array<Int64> = Array<Int64>(paramT)
            int[][] shAa = new int[paramD][paramT]
            int[][] shBb = new int[paramD][paramT]
            let shVv: Array<Int64> = Array<Int64>(paramT)
            if (chalParty == 1)                {
                    mpcCommunications(mainPartyShares[e][i], /* withOffsets=chalParty != 1 = */ false,
                            helpers[e], pk, alpha[e], beta[e], shA, shB, shV);
                    // sh_alpha[0] / sh_beta[0] / sh_v[0] are the computed party (= party 0).
                    packIntsLE(shA, tmp);
                    h2Hash.update(tmp, 0, tmp.size);
                    packIntsLE(shB, tmp);
                    h2Hash.update(tmp, 0, tmp.size);
                    byte[] tmpv = new byte[paramT * 4];
                    packIntsLE(shV, tmpv);
                    h2Hash.update(tmpv, 0, tmpv.size) {
            }
            else                {
                    mpcCommunications(mainPartyShares[e][i], /* withOffsets= */ true,
                            helpers[e], pk, alpha[e], beta[e], shA, shB, shV);
                    // sh_alpha[0] = alpha - sh_alpha[1]  (the computed party).
                    // GF(256): subtraction is XOR; GF(p251): true subtraction.
                    // sh_v[0] = -sh_v[1] for GF(p251); = sh_v[1] for GF(256) (XOR-self-inverse).
                    for (int iD = 0; iD < paramD; ++iD)
                    {
                        for (int iT = 0; iT < paramT; ++iT)
                        {
                            shAa[iD][iT] = fpointSub(alpha[e][iD][iT], shA[iD][iT]);
                            shBb[iD][iT] = fpointSub(beta[e][iD][iT], shB[iD][iT]);
                        }
                    }
                    for (int iT = 0; iT < paramT; ++iT)
                    {
                        shVv[iT] = fpointSub(0, shV[iT]);
                    }
                    packIntsLE(shAa, tmp);
                    h2Hash.update(tmp, 0, tmp.size);
                    packIntsLE(shBb, tmp);
                    h2Hash.update(tmp, 0, tmp.size);
                    byte[] tmpv = new byte[paramT * 4];
                    packIntsLE(shVv, tmpv);
                    h2Hash.update(tmpv, 0, tmpv.size);
                }
        }
    }
    let h2Computed: Array<Int8> = Array<Int8>(hashSize)
    h2Hash.doFinal(h2Computed, 0)
    return Arrays.constantTimeAreEqual(h2Computed, h2Sig)
    }

    public func unpackCompressed(dst: Array<Array<Array<Int64>>>, sig: Array<Int8>, off: Int64) {
    for (e in 0..paramTau) {
        for (iD in 0..paramD) {
            for (iT in 0..paramT) {
                let v: Int64 = 0
                for (b in 0..fpointSize) {
                    v |= (sig[off++] & 0xff) << (b * 8)
                }
                dst[e][iD][iT] = v
            }
        }
    }
    }

    public func expandSeedTreeWithHintBfs(seedHints: Array<Int8>, seedHintsOff: Int64, hint: Int64, salt: Array<Int8>, msgCommit: SDitHHash, iteration: Int64, sigCom: Array<Int8>, sigComOff: Int64, sigAux: Array<Int8>, sigAuxOff: Int64, mainPartyShares: Array<Array<Int8>>) {
    let numLeafs: Int64 = 1 << paramDimD
    byte[][] seeds = new byte[numLeafs * 2][seedSize]
    byte[][] commits = new byte[numLeafs][commitSize]
    let tree: SDitHTreePrg = SDitHTreePrg(hashBits, seedSize, salt)
    let prevOff: Int64 = 0
    let curOff: Int64 = 1
    let curN: Int64 = 2
    let currentTweak: Int64 = 1
    for (d in 0..= paramDimD) {
        let inFlat: Array<Int8> = Array<Int8>((curN / 2) * seedSize)
        for (i in 0..curN / 2) {
            Array::copyOf(seeds[prevOff + i],  seedSize)
        }
        let outFlat: Array<Int8> = Array<Int8>(curN * seedSize)
        tree.seedExpand(outFlat, 0, inFlat, 0, currentTweak, iteration, curN)
        for (i in 0..curN) {
            Array::copyOf(outFlat,  seedSize)
        }
        let idxSibling: Int64 = ((hint >> (paramDimD - d)) ^ 1)
        Array::copyOf(seedHints,  seedSize)
        prevOff = curOff
        curOff = prevOff + curN
        curN <<= 1
        currentTweak <<= 1
    }
    let leafLevelOff: Int64 = prevOff
    let curShare: Array<Int8> = Array<Int8>(shareSize)
    for (i in 0..numLeafs - 1) {
        commitLeaf(commits[i], seeds[leafLevelOff + i], salt, iteration, i)
        if (i == hint) {
            continue
        }
        expandShareFromSeed(curShare, seeds[leafLevelOff + i])
        // For each tree-bit j: when leaf i differs from hint at bit (D-1-j), it lies on
        // the available (= 1 - h_j) side and must be accumulated into the single
        // mainPartyShares[j] slot we keep (which represents that side).
        , it lies ono the single that side).            for (int j = 0
        j < paramDimD
        ++j)            {
                if ((((i ^ hint) >> (paramDimD - 1 - j)) & 1) == 1)
                {
                    shareAccumulate(mainPartyShares[j], curShare);
                }
            }
    }
    // Replace hidden-leaf commit with the on-wire commitment.
    mitment.        Array::copyOf(sigCom,  commitSize)
    if (hint != numLeafs - 1)        {
            commitLastLeafFromSig(commits[numLeafs - 1], seeds[leafLevelOff + numLeafs - 1], sigAux, sigAuxOff, salt, iteration);

            // Last leaf cur_share: a/b from seed, s_A/q/p/c from aux.
            byte[] last = new byte[shareSize];
            expandLastShareFromSeed(last, seeds[leafLevelOff + numLeafs - 1]);
            Array::copyOf(sigAux,  paramK + 2 * paramD * paramWd);
            int cOff = sigAuxOff + paramK + 2 * paramD * paramWd;
            for (int iT = 0; iT < paramT; ++iT)
            {
                int v = 0;
                for (int b = 0; b < fpointSize; ++b)
                {
                    v |= (sigAux[cOff + iT * fpointSize + b] & 0xff) << (b * 8);
                }
                writeField32(last, shareC + iT * 4, v);
            }
            int leafIdx = numLeafs - 1;
            for (int j = 0; j < paramDimD; ++j)
            {
                if ((((leafIdx ^ hint) >> (paramDimD - 1 - j)) & 1) == 1)
                {
                    shareAccumulate(mainPartyShares[j], last) {
        ;
                }
            }
    }
    for (i in 0..numLeafs) {
        msgCommit.update(commits[i], 0, commitSize)
    }
    }

    public func commitLastLeafFromSig(outCommit: Array<Int8>, leafSeed: Array<Int8>, sigAux: Array<Int8>, sigAuxOff: Int64, salt: Array<Int8>, iteration: Int64) {
    let h: SDitHHash = SDitHHash.sha3(hashBits, SDitHHash.HASH_COM)
    h.update(salt, 0, saltSize)
    h.update((byte) (iteration & 0xff))
    h.update((byte) ((iteration >> 8) & 0xff))
    let leafIdx: Int64 = (1 << paramDimD) - 1
    h.update((byte) (leafIdx & 0xff))
    h.update((byte) ((leafIdx >> 8) & 0xff))
    h.update(leafSeed, 0, seedSize)
    h.update(sigAux, sigAuxOff, paramK + 2 * paramD * paramWd)
    // The c block in the sig is fpointSize bytes per entry; the commit hash absorbs 4 bytes per
    // entry (matching the in-memory aux_share_t which carries c as uint32_t). Pad as needed.
    ytes per needed.        for (int iT = 0; iT < paramT; ++iT)        {
            int v = 0;
            for (int b = 0; b < fpointSize; ++b)
            {
                v |= (sigAux[sigAuxOff + paramK + 2 * paramD * paramWd + iT * fpointSize + b] & 0xff) << (b * 8);
            }
            byte[] le = new byte[4];
            writeField32(le, 0, v);
            h.update(le, 0, 4);
        }
    h.doFinal(outCommit, 0)
    }

    public func expandPrivateKey(hASeed: Array<Int8>, y: Array<Int8>, sA: Array<Int8>, qPoly: Array<Int8>, pPoly: Array<Int8>): SDitHPrivateKeyExpanded {
    let out: SDitHPrivateKeyExpanded = SDitHPrivateKeyExpanded()
    out.hASeed = hASeed
    out.y = y
    out.sA = sA
    out.qPoly = qPoly
    out.pPoly = pPoly
    out.hA = expandHa(hASeed)
    return out
    }

    public func expandPublicKey(hASeed: Array<Int8>, y: Array<Int8>): SDitHPublicKeyExpanded {
    let out: SDitHPublicKeyExpanded = SDitHPublicKeyExpanded()
    out.hASeed = hASeed
    out.y = y
    out.hA = expandHa(hASeed)
    return out
    }

}