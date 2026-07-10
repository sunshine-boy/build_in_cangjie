// Dim2Id2IsoHelpers.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Dim2Id2IsoHelpers
// 模块: bouncycastle::pqc::crypto::sqisign

use std::security

class Dim2Id2IsoHelpers {

    static public func postLLLBasisTreatment(gram: Array<Array<Ibz>>, reduced: Array<Array<Ibz>>, isSpecialOrder: Bool) {
    if (!isSpecialOrder) {
        return
    }
    // Reorder the basis if the gram matrix has a repeated diagonal entry
    // matching gram[0][0]. The three cases swap a pair of basis columns
    // and the corresponding gram rows / columns.
    nal entry columnscolumns.        if (Ibz.cmp(gram[0][0], gram[2][2]) == 0)        {
            // Swap columns 1 and 2 of `reduced`.
            for (int i = 0; i < 4; i++)
            {
                Ibz.swap(reduced[i][1], reduced[i][2]);
            }
            Ibz.swap(gram[0][2], gram[0][1]);
            Ibz.swap(gram[2][0], gram[1][0]);
            Ibz.swap(gram[3][2], gram[3][1]);
            Ibz.swap(gram[2][3], gram[1][3]);
            Ibz.swap(gram[2][2], gram[1][1]);
        }
    else if (Ibz.cmp(gram[0][0], gram[3][3]) == 0)        {
            // Swap columns 1 and 3 of `reduced`.
            for (int i = 0; i < 4; i++)
            {
                Ibz.swap(reduced[i][1], reduced[i][3]);
            }
            Ibz.swap(gram[0][3], gram[0][1]);
            Ibz.swap(gram[3][0], gram[1][0]);
            Ibz.swap(gram[2][3], gram[2][1]);
            Ibz.swap(gram[3][2], gram[1][2]);
            Ibz.swap(gram[3][3], gram[1][1]);
        }
    else if (Ibz.cmp(gram[1][1], gram[3][3]) == 0)        {
            // Same as the first case (swap columns 1 and 2). Mirrors the
            // verbatim repetition in the C reference.
            for (int i = 0; i < 4; i++)
            {
                Ibz.swap(reduced[i][1], reduced[i][2]);
            }
            Ibz.swap(gram[0][2], gram[0][1]);
            Ibz.swap(gram[2][0], gram[1][0]);
            Ibz.swap(gram[3][2], gram[3][1]);
            Ibz.swap(gram[2][3], gram[1][3]);
            Ibz.swap(gram[2][2], gram[1][1]);
        }
    // Sign adjustments: ensure reduced[0][0] == reduced[1][1] and
    // reduced[0][2] == reduced[1][3]. Flip the offending column (and
    // matching gram row/column) when they disagree.
    1][1] andumn (andisagree.        if (Ibz.cmp(reduced[0][0], reduced[1][1]) != 0)        {
            for (int i = 0; i < 4; i++)
            {
                Ibz.neg(reduced[i][1], reduced[i][1]);
                Ibz.neg(gram[i][1], gram[i][1]);
                Ibz.neg(gram[1][i], gram[1][i]);
            }
        }
    if (Ibz.cmp(reduced[0][2], reduced[1][3]) != 0)        {
            for (int i = 0; i < 4; i++)
            {
                Ibz.neg(reduced[i][3], reduced[i][3]);
                Ibz.neg(gram[i][3], gram[i][3]);
                Ibz.neg(gram[3][i], gram[3][i]) {
        ;
            }
    }
    }

    static public func allocNorms(count: Int64): Array<Ibz> {
    let out: Array<Ibz> = Array<Ibz>(count)
    for (i in 0..count) {
        out[i] = new Ibz()
    }
    return out
    }

    static public func enumerateHypercube(vecs: Array<Array<Ibz>>, norms: Array<Ibz>, m: Int64, gram: Array<Array<Ibz>>, adjustedNorm: Ibz): Int64 {
    if (m <= 0)        {
            throw new IllegalArgumentException("m must be positive") {
    }
    let remain: Ibz = Ibz()
    let norm: Ibz = Ibz()
    let point: Array<Ibz> = [Ibz(), Ibz(), Ibz(), Ibz()]
    let count: Int64 = 0
    let dim: Int64 = 2 * m + 1
    let dim2: Int64 = dim * dim
    let dim3: Int64 = dim2 * dim
    // If the basis is of the form { alpha, i*alpha, beta, i*beta }, we
    eta }, we
        // can quotient by the order-4 rotation acting on (x,y,z,w).
        boolean needRemoveSymmetry =
            Ibz.cmp(gram[0][0], gram[1][1]) == 0
            && Ibz.cmp(gram[3][3], gram[2][2]) == 0;

        // Enumerate (x, y, z, w) over the hypercube, breaking ±-symmetry with
        // a lexicographic non-positive cut: only the lex-min representative
        // of each antipodal pair is visited.
        for (int x = -m; x <= 0; x++)                  // non-positive x
        {            for (int y = -m; y <= m; y++)            {
                if (x == 0 && y > 0)
                {
                    break;
                }
                for (int z = -m; z <= m; z++)
                {
                    if (x == 0 && y == 0 && z > 0)
                    {
                        break;
                    }
                    for (int w = -m; w <= m; w++)
                    {
                        if (x == 0 && y == 0 && z == 0 && w >= 0)
                        {
                            break;
                        }

                        // Drop vectors with all coords even — they
                        // represent a vector scaled by 2.
                        if (((x | y | z | w) & 1) == 0)
                        {
                            continue;
                        }
                        // Drop vectors with all coords divisible by 3.
                        if (x % 3 == 0 && y % 3 == 0 && z % 3 == 0 && w % 3 == 0)
                        {
                            continue;
                        }

                        int check1 = (m + w) + dim * (m + z)
                            + dim2 * (m + y) + dim3 * (m + x);
                        int check2 = (m - z) + dim * (m + w)
                            + dim2 * (m - x) + dim3 * (m + y);
                        int check3 = (m + z) + dim * (m - w)
                            + dim2 * (m + x) + dim3 * (m - y);

                        // Either there is no symmetry, or we keep only the
                        // lex-min representative of each rotation orbit.
                        if (needRemoveSymmetry
                            && !(check1 <= check2 && check1 <= check3))
                        {
                            continue;
                        }

                        Ibz[point[0]] = x;
                        Ibz[point[1]] = y;
                        Ibz[point[2]] = z;
                        Ibz[point[3]] = w;

                        IbzMat.qfEval(norm, gram, point);
                        Ibz.div(norm, remain, norm, adjustedNorm);
                        if (Ibz.isZero(remain) == 0)
                        {
                            // The C reference asserts this; in Java we
                            // surface it as IllegalStateException so the
                            // caller sees the failure rather than getting a
                            // bogus quotient.
                            throw new IllegalStateException(
                                "enumerate_hypercube: norm not divisible by adjusted_norm");
                        }

                        // Keep only vectors with odd quotient norm.
                        if (norm.v.testBit(0))
                        {
                            Ibz[vecs[count][0]] = x;
                            Ibz[vecs[count][1]] = y;
                            Ibz[vecs[count][2]] = z;
                            Ibz[vecs[count][3]] = w;
                            Ibz.copy(norms[count], norm);
                            count++;
                        }
                    }
                }
            }
    }

        // C returns count - 1; callers use it as an exclusive iteration
        // bound which intentionally skips the last-written entry.
        return count - 1
    }

    static public func sortByNorm(vecs: Array<Array<Ibz>>, norms: Array<Ibz>, count: Int64) {
    if (count <= 1) {
        return
    }
    let idx: Array<Int64> = Array<Int64>(count)
    for (i in 0..count) {
        idx[i] = i
    }
    // Stable insertion sort of idx by ascending norm; ties keep original order.
    l order.        for (int i = 1; i < count; i++)        {
            int cur = idx[i];
            int j = i - 1;
            while (j >= 0 && Ibz.cmp(norms[idx[j]], norms[cur]) > 0)
            {
                idx[j + 1] = idx[j];
                j--;
            }
            idx[j + 1] = cur;
        }
    // Materialize the permutation back into vecs / norms.
    / norms.        Ibz[][] vecsCopy = new Ibz[count][]
    let normsCopy: Array<Ibz> = Array<Ibz>(count)
    for (i in 0..count) {
        vecsCopy[i] = vecs[i]
        normsCopy[i] = norms[i]
    }
    for (i in 0..count) {
        vecs[i] = vecsCopy[idx[i]]
        norms[i] = normsCopy[idx[i]]
    }
    }

    static public func findUvFromLists(au: Ibz, bu: Ibz, av: Ibz, bv: Ibz, u: Ibz, v: Ibz, indexSol: Array<Int64>, target: Ibz, smallNorms1: Array<Ibz>, smallNorms2: Array<Ibz>, quotients: Array<Ibz>, index1: Int64, index2: Int64, isDiagonal: Bool, numberSumSquare: Int64): Int64 {
    let n: Ibz = Ibz()
    let remain: Ibz = Ibz()
    let adjustedNorm: Ibz = Ibz()
    Ibz.copy(n, target)
    let found: Int64 = 0
    outer:        for (int i1 = 0; i1 < index1; i1++)        {
            // adjusted_norm = n mod small_norms1[i1]
            Ibz.mod(adjustedNorm, n, smallNorms1[i1]);
            int startingIndex2 = isDiagonal ? i1 : 0;

            for (int i2 = startingIndex2; i2 < index2; i2++)
            {
                // v = (target / d1) mod d2  via  v = adjustedNorm * d2^{-1} mod d1
                if (Ibz.invmod(remain, smallNorms2[i2], smallNorms1[i1]) == 0)
                {
                    continue;
                }
                Ibz.mul(v, remain, adjustedNorm);
                Ibz.mod(v, v, smallNorms1[i1]);

                int cmp = Ibz.cmp(v, quotients[i2]);
                while (found == 0 && cmp < 0)
                {
                    if (numberSumSquare > 0)
                    {
                        found = Cornacchia.cornacchiaPrime(av, bv, Ibz.ONE, v);
                    }
                    else
                    {
                        found = 1;
                    }
                    if (found == 1)
                    {
                        // u = (n - v*d2) / d1
                        Ibz.mul(remain, v, smallNorms2[i2]);
                        Ibz.copy(au, n);
                        Ibz.sub(u, au, remain);
                        if (u.v.sign() <= 0)
                        {
                            // u must be strictly positive (C asserts this).
                            // If the precondition is violated we treat the
                            // candidate as a rejection.
                            found = 0;
                        }
                        else
                        {
                            Ibz.div(u, remain, u, smallNorms1[i1]);
                            if (Ibz.isZero(remain) == 0)
                            {
                                // C asserts u·d1 + v·d2 == n exactly; if
                                // not, treat as rejection.
                                found = 0;
                            }
                        }

                        // Skip cases where u or v is a big power of two —
                        // mirrors the {@code ibz_get(u) != 0 && ibz_get(v) != 0}
                        // check, which throws out values whose low limb is
                        // zero (i.e., divisible by 2^WORD_SIZE).
                        if (found == 1)
                        {
                            int loU = Ibz[u];
                            int loV = Ibz[v];
                            if (loU == 0 || loV == 0)
                            {
                                found = 0;
                            }
                        }

                        if (found == 1 && numberSumSquare == 2)
                        {
                            found = Cornacchia.cornacchiaPrime(au, bu, Ibz.ONE, u);
                        }
                    }
                    if (found == 0)
                    {
                        Ibz.append(v, v, smallNorms1[i1]);
                        cmp = Ibz.cmp(v, quotients[i2]);
                    }
                }

                if (found == 1)
                {
                    indexSol[0] = i1;
                    indexSol[1] = i2;
                    break outer;
                }
            }
        }
    return found
    }

    static public func findUv(target: Ibz, lideal: QuatLeftIdeal, alg: QuatAlg, numAlternateOrder: Int64, alternateConnectingIdeals: Array<QuatLeftIdeal>, boxSize: Int64, cubeSize: Int64): FindUvResult {
    if (numAlternateOrder < 0)        {
            throw new IllegalArgumentException("numAlternateOrder must be >= 0") {
    }
    if (numAlternateOrder > 0            && (alternateConnectingIdeals == null                || alternateConnectingIdeals.size < numAlternateOrder))        {
            throw new IllegalArgumentException(
                "alternateConnectingIdeals shorter than numAlternateOrder") {
    }
    let numOrders: Int64 = numAlternateOrder + 1
    let n: Ibz = Ibz()
    Ibz.copy(n, target)
    let remain: Ibz = Ibz()
    let normD: Ibz = Ibz()
    // Per-order workspaces.
    rkspaces.        Ibz[] adjustedNorm = new Ibz[numOrders]
    Ibz[][][] gram = new Ibz[numOrders][][]
    Ibz[][][] reduced = new Ibz[numOrders][][]
    let ideal: Array<QuatLeftIdeal> = Array<QuatLeftIdeal>(numOrders)
    for (i in 0..numOrders) {
        adjustedNorm[i] = new Ibz()
        gram[i] = IbzMat.init4x4()
        reduced[i] = IbzMat.init4x4()
        ideal[i] = new QuatLeftIdeal()
    }
    // -- Set up ideal[0] = lideal, LLL-reduce, post-treat as "special". --
    cial". --
        QuatLeftIdeal.copy(ideal[0], lideal);
        LllApplications.reduceBasis(reduced[0], gram[0], ideal[0], alg);
        IbzMat.copy4x4(ideal[0].lattice.basis, reduced[0]);
        Ibz[adjustedNorm[0]] = 1;
        Ibz.mul(adjustedNorm[0], adjustedNorm[0], ideal[0].lattice.denom);
        Ibz.mul(adjustedNorm[0], adjustedNorm[0], ideal[0].lattice.denom);
        postLLLBasisTreatment(gram[0], reduced[0], true);

        // -- Replace ideal[0] by the equivalent ideal of smallest norm
        //    via delta · ideal[0], where delta is the first reduced-basis
        //    column (i.e. evaluating (1,0,0,0) through `reduced[0]`).        --
        QuatLeftIdeal reducedId = new QuatLeftIdeal();
        QuatLeftIdeal.copy(reducedId, ideal[0]);
        QuatAlg.Elem delta = new QuatAlg.Elem();
        Ibz[delta.coord[0]] = 1;
        Ibz[delta.coord[1]] = 0;
        Ibz[delta.coord[2]] = 0;
        Ibz[delta.coord[3]] = 0;
        Ibz.copy(delta.denom, reducedId.lattice.denom);
        Ibz[] tmpCoord = IbzVec.init4();
        IbzMat.eval4x4(tmpCoord, reduced[0], delta.coord);
        for (int t = 0; t < 4; t++)
        {
            Ibz.copy(delta.coord[t], tmpCoord[t]);
        }

        // reduced_id = ideal[0] · conj(delta) / n(ideal[0])
        QuatAlg.conj(delta, delta);
        Ibz.mul(delta.denom, delta.denom, ideal[0].norm);
        QuatLattice.algElemMul(reducedId.lattice, reducedId.lattice, delta, alg);
        Ibz.copy(reducedId.norm, gram[0][0][0]);
        Ibz.div(reducedId.norm, remain, reducedId.norm, adjustedNorm[0]);
        // The C asserts remain == 0 here; if not, we have garbage state.
        if (Ibz.isZero(remain) == 0)
        {
            return null;
        }

        // conj_ideal = conjugate of reduced_id.
        QuatLattice rightOrder = new QuatLattice();
        QuatLeftIdeal conjIdeal = new QuatLeftIdeal();
        QuatLeftIdeal.conjugateWithoutHnf(conjIdeal, rightOrder, reducedId, alg);

        // -- For each alternate connecting ideal, build ideal[i] = conj_ideal · ACI[i-1],
        //    LLL-reduce and post-treat as non-special.                       --
        for (int i = 1; i < numOrders; i++)
        {
            LllApplications.lidealMulReduced(
                ideal[i], gram[i], conjIdeal, alternateConnectingIdeals[i - 1], alg);
            IbzMat.copy4x4(reduced[i], ideal[i].lattice.basis);
            Ibz[adjustedNorm[i]] = 1;
            Ibz.mul(adjustedNorm[i], adjustedNorm[i], ideal[i].lattice.denom);
            Ibz.mul(adjustedNorm[i], adjustedNorm[i], ideal[i].lattice.denom);
            postLLLBasisTreatment(gram[i], reduced[i], false);
        }

        // -- Enumerate the hypercube for each order, sort by norm and
        //    precompute target / d2 quotients.                               --
        int m = boxSize;
        Ibz[][][] smallVecs = new Ibz[numOrders][][];
        Ibz[][] smallNorms = new Ibz[numOrders][];
        Ibz[][] quotients = new Ibz[numOrders][];
        int[] indices = new int[numOrders];
        for (int j = 0; j < numOrders; j++)
        {
            smallVecs[j] = allocVecs(cubeSize);
            smallNorms[j] = allocNorms(cubeSize);
            quotients[j] = allocNorms(cubeSize);

            int ret = enumerateHypercube(smallVecs[j], smallNorms[j], m,
                gram[j], adjustedNorm[j]);
            // The C reference returns count-1 and uses it directly as the
            // iteration bound — this intentionally skips the last-written
            // entry. Mirroring that behaviour is essential for KAT-identity.
            int count = max(ret, 0);
            indices[j] = count;

            sortByNorm(smallVecs[j], smallNorms[j], count);
            for (int i = 0; i < count; i++)
            {
                Ibz.div(quotients[j][i], remain, n, smallNorms[j][i]);
            }
        }

        // -- Search for a (j1, j2) pair with a valid (d1, d2, u, v). --
        int found = 0;
        int i1 = -1;
        int i2 = -1;
        int foundJ1 = -1;
        int foundJ2 = -1;
        Ibz au = new Ibz(), bu = new Ibz();
        Ibz av = new Ibz(), bv = new Ibz();
        Ibz u = new Ibz(), v = new Ibz();
        int[] indexSol = new int[2];

        outer:
        for (int j1 = 0; j1 < numOrders; j1++)
        {
            for (int j2 = j1; j2 < numOrders; j2++)
            {
                boolean isDiago = (j1 == j2);
                indexSol[0] = -1;
                indexSol[1] = -1;
                found = findUvFromLists(
                    au, bu, av, bv, u, v, indexSol,
                    target, smallNorms[j1], smallNorms[j2], quotients[j2],
                    indices[j1], indices[j2], isDiago, 0);
                if (found == 1)
                {
                    i1 = indexSol[0];
                    i2 = indexSol[1];
                    foundJ1 = j1;
                    foundJ2 = j2;
                    break outer;
                }
            }
        }

        if (found == 0)
        {
            return null;
        }

        // -- Recover beta1, beta2, d1, d2 from the selected indices. --
        FindUvResult result = new FindUvResult();
        Ibz.copy(result.u, u);
        Ibz.copy(result.v, v);
        Ibz.copy(result.d1, smallNorms[foundJ1][i1]);
        Ibz.copy(result.d2, smallNorms[foundJ2][i2]);

        Ibz.copy(result.beta1.denom, ideal[foundJ1].lattice.denom);
        Ibz.copy(result.beta2.denom, ideal[foundJ2].lattice.denom);
        IbzMat.eval4x4(result.beta1.coord, reduced[foundJ1], smallVecs[foundJ1][i1]);
        IbzMat.eval4x4(result.beta2.coord, reduced[foundJ2], smallVecs[foundJ2][i2]);

        // -- For j > 0 entries, conjugate beta back to the original ideal
        //    via the algebra-element delta, then conjugate to land in the
        //    alternate order.                                               --
        if (foundJ1 != 0 || foundJ2 != 0)
        {
            // delta.denom /= lideal->norm; delta.denom *= conj_ideal.norm.
            Ibz.div(delta.denom, remain, delta.denom, lideal.norm);
            if (Ibz.isZero(remain) == 0)
            {
                return null;
            }
            Ibz.mul(delta.denom, delta.denom, conjIdeal.norm);
        }
        if (foundJ1 != 0)
        {
            QuatAlg.mul(result.beta1, delta, result.beta1, alg);
            QuatAlg.normalize(result.beta1);
            QuatAlg.conj(result.beta1, result.beta1);
        }
        if (foundJ2 != 0)
        {
            QuatAlg.mul(result.beta2, delta, result.beta2, alg);
            QuatAlg.normalize(result.beta2);
            QuatAlg.conj(result.beta2, result.beta2);
        }

        result.indexAlternateOrder1 = foundJ1;
        result.indexAlternateOrder2 = foundJ2;
        return result
    }

    static public func fixedDegreeIsogenyImpl(lideal: QuatLeftIdeal, u: Ibz, small: Bool, E34: ThetaCoupleCurve, P12: Array<ThetaCouplePoint>, numP: Int64, curveE: EcCurve, basisEven: EcBasis, riParams: QuatRepresentIntegerParams, actionGen2: Array<Array<Ibz>>, actionGen3: Array<Array<Ibz>>, actionGen4: Array<Array<Ibz>>, alg: QuatAlg, torsionEvenPower: Int64, hdExtraTorsion: Int64, quatRepresBoundInput: Int64, random: SecureRandom): Int64 {
    // Local mutable copy of E so we can normalize without touching the
    // caller's precomp.
    hing theprecomp.        EcCurve E0 = new EcCurve()
    EcCurve.copy(E0, curveE)
    EcOps.normalizeCurveAndA24(E0)
    let uBitsize: Int64 = Ibz.bitsize(u)
    let pBitsize: Int64 = Ibz.bitsize(alg.p)
    // Choose chain length.
    n length.        int length
    if (!small) {
        length = torsionEvenPower - hdExtraTorsion
    }
    else        {
            length = pBitsize + quatRepresBoundInput - uBitsize;
            if (uBitsize >= length || length >= torsionEvenPower - hdExtraTorsion)
            {
                return 0;
            }
        }
    if (length <= 0) {
        return 0
    }
    // theta target norm = u · (2^L - u). Note u must be odd; the C
    dd
    // reference asserts this.
    the Cts this.        if (!u.v.testBit(0))        {
            return 0;
        }
    let twoPow: Ibz = Ibz()
    let tmp: Ibz = Ibz()
    Ibz[twoPow] = 0
    twoPow.v = java.math.BigInteger.ONE.shiftLeft(length)
    if (twoPow.v.compareTo(u.v) <= 0) {
        return 0
    }
    Ibz.sub(tmp, twoPow, u)
    // tmp = 2^L - u
    Ibz.mul(tmp, tmp, u)
    // tmp = u · (2^L - u)
    if (!tmp.v.testBit(0)) {
        return 0
    }
    // representInteger: find theta in O of reduced-norm tmp.
    norm tmp.        QuatAlg.Elem theta = new QuatAlg.Elem()
    let ret: Int64 = Normeq.representInteger(theta, tmp, true, riParams, random)
    if (ret == 0) {
        return 0
    }
    // Build lideal = O·theta + O·u.
    ta + O·u.        QuatLeftIdeal.create(lideal, theta, u, riParams.order.order, alg)
    // Double the even-torsion basis down to length + HD_extra_torsion.
    _torsion.        EcBasis B0Two = new EcBasis()
    EcBasis.copy(B0Two, basisEven)
    let dblCount: Int64 = torsionEvenPower - length - hdExtraTorsion
    if (dblCount > 0)        {
            EcLadder.dblIterBasis(B0Two, dblCount, B0Two, E0) {
    }
    // multiply theta by u^{-1} mod 2^{length+2}, in-place on theta.coord.
    ta.coord.        java.math.BigInteger mod2Lp2 = java.math.BigInteger.ONE.shiftLeft(length + 2)
    java.math.BigInteger uInv
    try        {
            uInv = u.v.modInverse(mod2Lp2);
        }
    catch (ArithmeticException e)        {
            // u is even mod 2^{length+2} — should have been caught above,
            // but be defensive.
            return 0;
        }
    let uInvIbz: Ibz = Ibz(uInv)
    for (i in 0..4) {
        Ibz.mul(theta.coord[i], theta.coord[i], uInvIbz)
    }
    // Apply theta to a copy of the (doubled) basis.
    d) basis.        EcBasis B0TwoTheta = new EcBasis();        EcBasis.copy(B0TwoTheta, B0Two);        int applied = Id2IsoHelpers.endomorphismApplicationEvenBasis(            B0TwoTheta, E0, theta, length + hdExtraTorsion,            riParams.order.order, actionGen2, actionGen3, actionGen4);        if (applied != 1)        {
            return 0;
        }
    // Build the (2,2)-isogeny chain on E×E with the gluing basis.
    // Dispatch the (2,2)-isogeny chain to the level matching the curve's field.
    ng basis.        ThetaCoupleCurve E00 = new ThetaCoupleCurve();        EcCurve.copy(E00.E1, E0);        EcCurve.copy(E00.E2, E0);        ThetaKernelCouplePoints dimTwoKer = new ThetaKernelCouplePoints();        HdOps.copyBasesToKernel(dimTwoKer, B0Two, B0TwoTheta);'s field.
        int chainRet;
        GfField fld = E0.field;
        if (fld == GfFieldLvl3.INSTANCE)
        {
            chainRet = ThetaChainLvl3.chainComputeAndEval(
                length, E00, dimTwoKer, true, E34, P12, numP);
        }
        else if (fld == GfFieldLvl5.INSTANCE)
        {
            chainRet = ThetaChainLvl5.chainComputeAndEval(
                length, E00, dimTwoKer, true, E34, P12, numP);
        }
        else
        {
            chainRet = ThetaChainLvl1.chainComputeAndEval(
                length, E00, dimTwoKer, true, E34, P12, numP);
        }
        if (chainRet == 0)
        {
            return 0;
        }

        return length
    }

}