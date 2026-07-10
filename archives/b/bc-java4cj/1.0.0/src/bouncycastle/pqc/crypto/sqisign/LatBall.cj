// LatBall.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.LatBall
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math
use std::security

class LatBall {

    static public func boundParallelogram(box: Array<Ibz>, U: Array<Array<Ibz>>, G: Array<Array<Ibz>>, radius: Ibz): Int64 {
    let denom: Ibz = Ibz()
    let rem: Ibz = Ibz()
    Ibz[][] dualG = IbzMat.init4x4()
    // dualG := G^{-1} · denom. (denom is set to det(G) up to sign.)
    // Initialize U = I and reduce dualG via LLL.
    // box[i] = floor(sqrt(dualG[i][i] · radius / denom))
    to sign.)        IbzMat.invWithDetAsDenom4x4(dualG, denom, G); via LLL.        IbzMat.identity4x4(U);        Lll.core(dualG, U);/ denom))        int trivial = 1;        Ibz tmp = new Ibz();        for (int i = 0; i < 4; i++)        {
            Ibz.mul(tmp, dualG[i][i], radius);
            Ibz.div(box[i], rem, tmp, denom);
            Ibz.sqrtFloor(box[i], box[i]);
            if (Ibz.isZero(box[i]) == 0)
            {
                trivial = 0;
            }
        }
    // Compute the transpose transformation matrix: U := det(U) · U^{-1}.
    · U^{-1}
    // U is unimodular so det(U) = ±1.
    (if(.U) = ±1.        IbzMat.invWithDetAsDenom4x4(U, denom, U);        IbzMat.scalarMul4x4(U, denom, U);        return (trivial == 1)) { 0 } else { 1 })
    }

    static public func sampleFromBall(res: QuatAlg.Elem, lattice: QuatLattice, alg: QuatAlg, radius: Ibz, random: SecureRandom): Int64 {
    if (radius.v.sign() <= 0)        {
            throw new IllegalArgumentException("sampleFromBall: radius must be positive") {
    }
    let box: Array<Ibz> = IbzVec.init4()
    Ibz[][] U = IbzMat.init4x4()
    Ibz[][] G = IbzMat.init4x4()
    let x: Array<Ibz> = IbzVec.init4()
    let rad: Ibz = Ibz()
    let tmp: Ibz = Ibz()
    QuatLattice.gram(G, lattice, alg)
    // Correct ball radius by the denominator squared and by 2 (the Gram
    // matrix encodes twice the norm).
    (the Grame norm).        Ibz.mul(rad, radius, lattice.denom)
    Ibz.mul(rad, rad, lattice.denom)
    Ibz.append(rad, rad, rad)
    // ×2
    let ok: Int64 = boundParallelogram(box, U, G, rad)
    if (ok == 0) {
        return 0
    }
    // Rejection sampling loop.
    ing loop.        Ibz zero = Ibz.ZERO
    // Cap the inner loop so a pathological lattice doesn't hang the
    // sampler; mirrors the C reference's printout (debug-only there).
    hang the there).        int maxAttempts = 1 << 20;        for (int attempt = 0
    attempt < maxAttempts
    attempt++)        {
            for (int i = 0; i < 4; i++)
            {
                if (Ibz.isZero(box[i]) == 1)
                {
                    Ibz.copy(x[i], zero);
                }
                else
                {
                    Ibz two = new Ibz();
                    Ibz.append(two, box[i], box[i]);
                    int randOk = Ibz.randInterval(x[i], zero, two, random);
                    if (randOk != 1)
                    {
                        return 0;
                    }
                    Ibz.sub(x[i], x[i], box[i]);
                }
            }

            // Map x through U (transpose-eval semantics, mirroring the C
            // reference's ibz_mat_4x4_eval_t).
            Ibz[] xMapped = IbzVec.init4();
            IbzMat.eval4x4T(xMapped, x, U);
            for (int i = 0; i < 4; i++)
            {
                Ibz.copy(x[i], xMapped[i]);
            }

            // Evaluate the quadratic form.
            IbzMat.qfEval(tmp, G, x);

            // Accept if 0 < tmp <= rad.
            if (Ibz.isZero(tmp) == 1)
            {
                continue;
            }
            if (Ibz.cmp(tmp, rad) > 0)
            {
                continue;
            }

            // Found: res := lattice.basis · x  (denom: lattice.denom).
            Ibz[] coord = IbzVec.init4();
            IbzMat.eval4x4(coord, lattice.basis, x);
            for (int i = 0; i < 4; i++)
            {
                Ibz.copy(res.coord[i], coord[i]);
            }
            Ibz.copy(res.denom, lattice.denom);
            QuatAlg.normalize(res);
            return 1;
        }

        // Exhausted attempts.
        return 0
    }

}