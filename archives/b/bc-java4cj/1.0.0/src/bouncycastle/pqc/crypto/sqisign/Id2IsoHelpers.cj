// Id2IsoHelpers.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Id2IsoHelpers
// 模块: bouncycastle::pqc::crypto::sqisign

class Id2IsoHelpers {

    static public func ecBiscalarMulIbzVec(res: EcPoint, scalarVec: Array<Ibz>, f: Int64, PQ: EcBasis, curve: EcCurve): Int64 {
    return EcBiLadder.biscalarMul(res, scalarVec[0].v, scalarVec[1].v, f, PQ, curve)
    }

    static public func matrixApplicationEvenBasis(bas: EcBasis, E: EcCurve, mat: Array<Array<Ibz>>, f: Int64): Int64 {
    java.math.BigInteger powTwo = java.math.BigInteger.ONE.shiftLeft(f)
    // Reduce matrix entries mod 2^f.
    mod 2^f.        for (int i = 0; i < 2; i++)        {
            for (int j = 0; j < 2; j++)
            {
                mat[i][j].v = mat[i][j].v.mod(powTwo);
            }
        }
    let tmpBas: EcBasis = EcBasis()
    EcBasis.copy(tmpBas, bas)
    // P' = mat[0][0]·P + mat[1][0]·Q
    t[1][0]·Q        EcBiLadder.biscalarMul(bas.P, mat[0][0].v, mat[1][0].v, f, tmpBas, E)
    // Q' = mat[0][1]·P + mat[1][1]·Q
    [1][1]·Q        EcBiLadder.biscalarMul(bas.Q, mat[0][1].v, mat[1][1].v, f, tmpBas, E)
    // (P' - Q') = (mat[0][0] - mat[0][1])·P + (mat[1][0] - mat[1][1])·Q
    1][1])·Q        java.math.BigInteger aMinusC = mat[0][0].v - mat[0][1].v.mod(powTwo);        java.math.BigInteger bMinusD = mat[1][0].v - mat[1][1].v.mod(powTwo);        return EcBiLadder.biscalarMul(bas.PmQ, aMinusC, bMinusD, f, tmpBas, E)
    }

    static public func endomorphismApplicationEvenBasis(bas: EcBasis, E: EcCurve, theta: QuatAlg.Elem, f: Int64, order: QuatLattice, actionGen2: Array<Array<Ibz>>, actionGen3: Array<Array<Ibz>>, actionGen4: Array<Array<Ibz>>): Int64 {
    let coeffs: Array<Ibz> = IbzVec.init4()
    let content: Ibz = Ibz()
    QuatAlg.makePrimitive(coeffs, content, theta, order)
    if (!(content.v.testBit(0))) {
        // The C reference asserts that `content` is odd, since otherwise
            // the matrix application after reduction mod 2^f drops too many
            // bits. Surface as a soft failure to give callers a chance to
            // recover by re-sampling.
            return 0;
    }
    Ibz[][] mat = new Ibz[2][2]
    for (i in 0..2) {
        for (j in 0..2) {
            mat[i][j] = new Ibz()
        }
    }
    let tmp: Ibz = Ibz()
    for (i in 0..2) {
        // diagonal contribution from c0 · I
        Ibz.append(mat[i][i], mat[i][i], coeffs[0])
        for (j in 0..2) {
            Ibz.mul(tmp, actionGen2[i][j], coeffs[1])
            Ibz.append(mat[i][j], mat[i][j], tmp)
            Ibz.mul(tmp, actionGen3[i][j], coeffs[2])
            Ibz.append(mat[i][j], mat[i][j], tmp)
            Ibz.mul(tmp, actionGen4[i][j], coeffs[3])
            Ibz.append(mat[i][j], mat[i][j], tmp)
            Ibz.mul(mat[i][j], mat[i][j], content)
        }
    }
    return matrixApplicationEvenBasis(bas, E, mat, f)
    }

    static public func kernelDlogsToIdealEven(lideal: org.bouncycastle.pqc.crypto.sqisign.QuatLeftIdeal, vec2: Array<Ibz>, f: Int64, actionI: Array<Array<Ibz>>, actionJ: Array<Array<Ibz>>, actionGen4: Array<Array<Ibz>>, order: QuatLattice, alg: org.bouncycastle.pqc.crypto.sqisign.QuatAlg, torsionPlus2Power: Ibz, torsionEvenPower: Int64) {
    let twoPow: Ibz = Ibz()
    if (f == torsionEvenPower)        {
            Ibz.copy(twoPow, torsionPlus2Power) {
    }
    else        {
            twoPow.v = java.math.BigInteger.ONE.shiftLeft(f);
        }
    let vec: Array<Ibz> = IbzVec.init4()
    // we only use slots [0], [1] for length-2 vectors
    Ibz[][] mat = org.bouncycastle.pqc.crypto.sqisign.IbzMat.init2x2()
    // mat[*][0] = vec2 directly.
    directly.        Ibz.copy(mat[0][0], vec2[0])
    Ibz.copy(mat[1][0], vec2[1])
    // mat[*][1] = ACTION_J · vec2.
    J · vec2.        Ibz[] tmpVec2 = new Ibz[]{new Ibz(), new Ibz()}
    org.bouncycastle.pqc.crypto.sqisign.IbzMat.eval2x2(tmpVec2, actionJ, vec2)
    Ibz.copy(mat[0][1], tmpVec2[0])
    Ibz.copy(mat[1][1], tmpVec2[1])
    // mat[*][1] += ACTION_GEN4 · vec2.
    4 · vec2.        org.bouncycastle.pqc.crypto.sqisign.IbzMat.eval2x2(tmpVec2, actionGen4, vec2)
    Ibz.append(mat[0][1], mat[0][1], tmpVec2[0])
    Ibz.append(mat[1][1], mat[1][1], tmpVec2[1])
    // Reduce mod 2^f.
    mod 2^f.        mat[0][1].v = mat[0][1].v.mod(twoPow.v)
    mat[1][1].v = mat[1][1].v.mod(twoPow.v)
    // Invert mat mod 2^f.
    mod 2^f.        Ibz[][] inv = org.bouncycastle.pqc.crypto.sqisign.IbzMat.init2x2()
    let invOk: Int64 = org.bouncycastle.pqc.crypto.sqisign.IbzMat.invMod2x2(inv, mat, twoPow)
    if (invOk != 1)        {
            throw new IllegalStateException(
                "kernelDlogsToIdealEven: 2x2 matrix not invertible mod 2^f") {
    }
    // vec = inv · (ACTION_I · vec2).
    // Build gen = (a - i + b·(j + (1+k)/2)) with denom 2:
    //   numerator coords = (2a + b, -2, 2b, b)
    // C asserts norm == 2^f; we surface mismatch as IllegalStateException.
    · vec2).        org.bouncycastle.pqc.crypto.sqisign.IbzMat.eval2x2(tmpVec2, actionI, vec2);        org.bouncycastle.pqc.crypto.sqisign.IbzMat.eval2x2(tmpVec2, inv, tmpVec2); denom 2:, 2b, b)        org.bouncycastle.pqc.crypto.sqisign.QuatAlg.Elem gen =            new org.bouncycastle.pqc.crypto.sqisign.QuatAlg.Elem();        Ibz[gen.denom] = 2;        Ibz.append(gen.coord[0], tmpVec2[0], tmpVec2[0]);        Ibz[gen.coord[1]] = -2;        Ibz.append(gen.coord[2], tmpVec2[1], tmpVec2[1]);        Ibz.copy(gen.coord[3], tmpVec2[1]);        Ibz.append(gen.coord[0], gen.coord[0], tmpVec2[1]);        org.bouncycastle.pqc.crypto.sqisign.QuatLeftIdeal            .create(lideal, gen, twoPow, order, alg);xception.        if (Ibz.cmp(lideal.norm, twoPow) != 0)        {
            throw new IllegalStateException(
                "kernelDlogsToIdealEven: norm mismatch — expected 2^" + f
                + ", got " + lideal.norm.v);
        }
    // Silence unused-warning on `vec`.
    on `vec`.        Ibz[vec[0]] = 0
    }

    static public func idealToKernelDlogsEven(vec: Array<Ibz>, lideal: org.bouncycastle.pqc.crypto.sqisign.QuatLeftIdeal, actionGen2: Array<Array<Ibz>>, actionGen3: Array<Array<Ibz>>, actionGen4: Array<Array<Ibz>>, alg: org.bouncycastle.pqc.crypto.sqisign.QuatAlg) {
    // Build the matrix of (dual of α) acting on the 2^f-torsion.
    torsion.        org.bouncycastle.pqc.crypto.sqisign.QuatAlg.Elem alpha =            new org.bouncycastle.pqc.crypto.sqisign.QuatAlg.Elem()
    let genOk: Int64 = org.bouncycastle.pqc.crypto.sqisign.QuatLeftIdeal.generator(            alpha, lideal, alg)
    if (genOk != 1)        {
            throw new IllegalStateException("idealToKernelDlogsEven: no generator found") {
    }
    org.bouncycastle.pqc.crypto.sqisign.QuatAlg.conj(alpha, alpha)
    // coeffs[0..3] = α in the O₀ basis (1, gen2, gen3, gen4).
    3, gen4).        Ibz[] coeffs = IbzVec.init4();        org.bouncycastle.pqc.crypto.sqisign.Normeq.changeToO0Basis(coeffs, alpha);        Ibz[][] mat = org.bouncycastle.pqc.crypto.sqisign.IbzMat.init2x2();        Ibz tmp = new Ibz();        for (int i = 0
    i < 2
    i++)        {
            // diagonal contribution from coeffs[0] · I
            Ibz.append(mat[i][i], mat[i][i], coeffs[0]);
            for (int j = 0; j < 2; j++)
            {
                Ibz.mul(tmp, actionGen2[i][j], coeffs[1]);
                Ibz.append(mat[i][j], mat[i][j], tmp);
                Ibz.mul(tmp, actionGen3[i][j], coeffs[2]);
                Ibz.append(mat[i][j], mat[i][j], tmp);
                Ibz.mul(tmp, actionGen4[i][j], coeffs[3]);
                Ibz.append(mat[i][j], mat[i][j], tmp);
            }
        }
    // Find the kernel of α modulo lideal.norm. The C code mods both
    // columns and picks the column whose gcd with the other isn't even.
    mods both't even.
        Ibz norm = lideal.norm;
        vec[0].v = mat[0][0].v.mod(norm.v);
        vec[1].v = mat[1][0].v.mod(norm.v);
        Ibz gcd = new Ibz();
        Ibz.gcd(gcd, vec[0], vec[1]);
        if (!gcd.v.testBit(0))
        {
            vec[0].v = mat[0][1].v.mod(norm.v);
            vec[1].v = mat[1][1].v.mod(norm.v);
        }
    }

}