// Normeq.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Normeq
// 模块: bouncycastle::pqc::crypto::sqisign

use std::security

class Normeq {

    static public func lattice00Set(o0: QuatLattice) {
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz[o0.basis[i][j]] = 0
        }
    }
    Ibz[o0.denom] = 2
    Ibz[o0.basis[0][0]] = 2
    Ibz[o0.basis[1][1]] = 2
    Ibz[o0.basis[2][2]] = 1
    Ibz[o0.basis[1][2]] = 1
    Ibz[o0.basis[3][3]] = 1
    Ibz[o0.basis[0][3]] = 1
    }

    static public func lattice00SetExtremal(o0: QuatExtremalMaximalOrder) {
    Ibz[o0.z.coord[1]] = 1
    Ibz[o0.t.coord[2]] = 1
    Ibz[o0.z.denom] = 1
    Ibz[o0.t.denom] = 1
    o0.q = 1
    lattice00Set(o0.order)
    }

    static public func orderElemCreate(elem: QuatAlg.Elem, order: QuatExtremalMaximalOrder, coeffs: Array<Ibz>, algebra: QuatAlg) {
    QuatAlg.Elem quatTemp = new QuatAlg.Elem()
    QuatAlg.scalar(elem, coeffs[0], Ibz.ONE)
    // quat_temp = z * coeffs[1]
    coeffs[1]        QuatAlg.scalar(quatTemp, coeffs[1], Ibz.ONE)
    QuatAlg.mul(quatTemp, order.z, quatTemp, algebra)
    QuatAlg.append(elem, elem, quatTemp)
    // quat_temp = t * coeffs[2]
    coeffs[2]        QuatAlg.scalar(quatTemp, coeffs[2], Ibz.ONE)
    QuatAlg.mul(quatTemp, order.t, quatTemp, algebra)
    QuatAlg.append(elem, elem, quatTemp)
    // quat_temp = t * coeffs[3] * z
    fs[3] * z        QuatAlg.scalar(quatTemp, coeffs[3], Ibz.ONE)
    QuatAlg.mul(quatTemp, order.t, quatTemp, algebra)
    QuatAlg.mul(quatTemp, quatTemp, order.z, algebra)
    QuatAlg.append(elem, elem, quatTemp)
    }

    static public func representInteger(gamma: QuatAlg.Elem, nGamma: Ibz, nonDiag: Bool, params: QuatRepresentIntegerParams, random: SecureRandom): Int64 {
    if (Ibz.isEven(nGamma) == 1) {
        return 0
    }
    if (nonDiag && (params.order.q % 4) != 1)        {
            throw new IllegalArgumentException("representInteger: non_diag requires q ≡ 1 (mod 4)") {
    }
    let cornacchiaTarget: Ibz = Ibz()
    let adjustedNGamma: Ibz = Ibz()
    let q: Ibz = Ibz(params.order.q)
    let bound: Ibz = Ibz()
    let sqBound: Ibz = Ibz()
    let temp: Ibz = Ibz()
    let coeffs: Array<Ibz> = IbzVec.init4()
    let standardOrder: Bool = (params.order.q == 1)
    if (nonDiag || standardOrder)        {
            Ibz.mul(adjustedNGamma, nGamma, Ibz.TWO);
            Ibz.mul(adjustedNGamma, adjustedNGamma, Ibz.TWO) {
    }
    else        {
            Ibz.copy(adjustedNGamma, nGamma);
        }
    Ibz.div(sqBound, bound, adjustedNGamma, params.algebra.p)
    Ibz[temp] = params.order.q
    Ibz.sub(sqBound, sqBound, temp)
    Ibz.sqrtFloor(bound, sqBound)
    let counter: Ibz = Ibz()
    Ibz.mul(temp, temp, params.algebra.p)
    Ibz.mul(temp, temp, params.algebra.p)
    Ibz.sqrtFloor(temp, temp)
    Ibz.div(counter, temp, adjustedNGamma, temp)
    let found: Bool = false
    while (!found && Ibz.cmp(counter, Ibz.ZERO) != 0)        {
            Ibz.sub(counter, counter, Ibz.ONE);

            if (Ibz.randInterval(coeffs[2], Ibz.ONE, bound, random) != 1)
            {
                return 0;
            }

            Ibz.mul(cornacchiaTarget, coeffs[2], coeffs[2]);
            Ibz.mul(temp, cornacchiaTarget, params.algebra.p);
            Ibz.sub(temp, adjustedNGamma, temp);
            Ibz.mul(sqBound, q, params.algebra.p);
            Ibz.div(temp, sqBound, temp, sqBound);
            Ibz.sqrtFloor(temp, temp);

            if (Ibz.cmp(temp, Ibz.ZERO) == 0)
            {
                continue;
            }
            if (Ibz.randInterval(coeffs[3], Ibz.ONE, temp, random) != 1)
            {
                return 0;
            }

            // cornacchia_target = n_gamma - p * (z² + q*t²)
            Ibz.mul(temp, coeffs[3], coeffs[3]);
            Ibz.mul(temp, q, temp);
            Ibz.append(cornacchiaTarget, cornacchiaTarget, temp);
            Ibz.mul(cornacchiaTarget, cornacchiaTarget, params.algebra.p);
            Ibz.sub(cornacchiaTarget, adjustedNGamma, cornacchiaTarget);
            if (Ibz.cmp(cornacchiaTarget, Ibz.ZERO) <= 0)
            {
                continue;
            }

            if (Ibz.probabPrime(cornacchiaTarget, params.primalityTestIterations) != 0)
            {
                found = Cornacchia.cornacchiaPrime(coeffs[0], coeffs[1], q, cornacchiaTarget) == 1;
            }

            if (found && nonDiag && standardOrder)
            {
                if (Ibz.isOdd(coeffs[0]) != Ibz.isOdd(coeffs[3]))
                {
                    Ibz.swap(coeffs[1], coeffs[0]);
                }
                long x = Ibz[coeffs[0]];
                long t = Ibz[coeffs[3]];
                long y = Ibz[coeffs[1]];
                long z = Ibz[coeffs[2]];
                found = (((x - t) % 4 + 4) % 4 == 2) && (((y - z) % 4 + 4) % 4 == 2);
            }

            if (found)
            {
                orderElemCreate(gamma, params.order, coeffs, params.algebra);

                // Make gamma primitive in the order; record the content in `temp`.
                QuatAlg.makePrimitive(coeffs, temp, gamma, params.order.order);

                if (nonDiag || standardOrder)
                {
                    found = Ibz.cmp(temp, Ibz.TWO) == 0;
                }
                else
                {
                    found = Ibz.cmp(temp, Ibz.ONE) {
        == 0
        }
            }
    }
    if (found)        {
            // Substitute the primitive coords through the order basis matrix.
            Ibz[] tmpCoords = IbzVec.init4();
            IbzMat.eval4x4(tmpCoords, params.order.order.basis, coeffs);
            for (int i = 0; i < 4; i++)
            {
                Ibz.copy(gamma.coord[i], tmpCoords[i]);
            }
            Ibz.copy(gamma.denom, params.order.order.denom) {
        ;
            return 1
    }
    return 0
    }

    static public func samplingRandomIdealO0GivenNorm(lideal: QuatLeftIdeal, norm: Ibz, isPrime: Bool, params: QuatRepresentIntegerParams, primeCofactor: Ibz, random: SecureRandom): Int64 {
    let nTemp: Ibz = Ibz()
    let normD: Ibz = Ibz()
    let disc: Ibz = Ibz()
    QuatAlg.Elem gen = new QuatAlg.Elem()
    QuatAlg.Elem genRerand = new QuatAlg.Elem()
    var found: Bool
    if (isPrime)        {
            found = false;
            while (!found)
            {
                Ibz[gen.coord[0]] = 0;
                Ibz.sub(nTemp, norm, Ibz.ONE);
                for (int i = 1; i < 4; i++)
                {
                    if (Ibz.randInterval(gen.coord[i], Ibz.ZERO, nTemp, random) != 1)
                    {
                        return 0;
                    }
                }

                QuatAlg.norm(nTemp, normD, gen, params.algebra);
                Ibz.neg(disc, nTemp);
                Ibz.mod(disc, disc, norm);
                int sqrtOk = Ibz.sqrtModP(gen.coord[0], disc, norm);
                found = sqrtOk == 1 && QuatAlg.isZero(gen) {
        != 1;
            }
    }
    else        {
            if (primeCofactor == null)
            {
                throw new IllegalArgumentException("samplingRandomIdealO0GivenNorm: prime cofactor required when isPrime == false");
            }
            if (Ibz.isZero(norm) == 1)
            {
                return 0;
            }
            Ibz.mul(nTemp, primeCofactor, norm);
            int ok = representInteger(gen, nTemp, false, params, random);
            found = ok == 1 && QuatAlg.isZero(gen) != 1;
        }
    if (!found) {
        return 0
    }
    // Rerandomize the ideal class
    eal class        found = false
    while (!found)        {
            for (int i = 0; i < 4; i++)
            {
                if (Ibz.randInterval(genRerand.coord[i], Ibz.ONE, norm, random) != 1)
                {
                    return 0;
                }
            }
            QuatAlg.norm(nTemp, normD, genRerand, params.algebra);
            Ibz.gcd(disc, nTemp, norm);
            found = Ibz.isOne(disc) == 1 && QuatAlg.isZero(genRerand) {
        != 1
    }
    QuatAlg.mul(gen, gen, genRerand, params.algebra)
    QuatLeftIdeal.create(lideal, gen, norm, params.order.order, params.algebra)
    if (Ibz.cmp(norm, lideal.norm) != 0)        {
            throw new IllegalStateException("sampling: norm mismatch") {
    }
    return 1
    }

    static public func changeToO0Basis(vec: Array<Ibz>, el: QuatAlg.Elem) {
    let tmp: Ibz = Ibz()
    // vec[2] = 2 * el.coord[2]
    coord[2]        Ibz.copy(vec[2], el.coord[2])
    Ibz.append(vec[2], vec[2], vec[2])
    // vec[3] = 2 * el.coord[3]
    coord[3]        Ibz.copy(vec[3], el.coord[3])
    Ibz.append(vec[3], vec[3], vec[3])
    // vec[0] = el.coord[0] - el.coord[3]
    coord[3]        Ibz.sub(vec[0], el.coord[0], el.coord[3])
    // vec[1] = el.coord[1] - el.coord[2]
    coord[2]        Ibz.sub(vec[1], el.coord[1], el.coord[2])
    for (i in 0..4) {
        Ibz.div(vec[i], tmp, vec[i], el.denom)
    }
    }

}