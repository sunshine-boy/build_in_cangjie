// ThetaGluingCompute.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.ThetaGluingCompute
// 模块: bouncycastle::pqc::crypto::sqisign

class ThetaGluingCompute {

    static public func zAndDet(field: GfField, zInv: Fp2, detInv: Fp2, P4: EcPoint, P2: EcPoint) {
    let tmp: Fp2 = Fp2.zero()
    Fp2.copy(zInv, P4.z)
    field.fp2Mul(detInv, P4.x, P2.z)
    field.fp2Mul(tmp, P4.z, P2.x)
    field.fp2Sub(detInv, detInv, tmp)
    }

    static public func computeTranslationMatrix(field: GfField, G: TranslationMatrix, P4: EcPoint, P2: EcPoint, zInv: Fp2, detInv: Fp2) {
    let tmp: Fp2 = Fp2.zero()
    // G.g10 = P4.x * P2.x * detInv - P4.x / P4.z
    .x / P4.z        field.fp2Mul(tmp, P4.x, zInv)
    field.fp2Mul(G.g10, P4.x, P2.x)
    field.fp2Mul(G.g10, G.g10, detInv)
    field.fp2Sub(G.g10, G.g10, tmp)
    // G.g11 = P2.x * detInv * P4.z
    nv * P4.z        field.fp2Mul(G.g11, P2.x, detInv)
    field.fp2Mul(G.g11, G.g11, P4.z)
    // G.g00 = -G.g11
    = -G.g11        field.fp2Neg(G.g00, G.g11)
    // G.g01 = -P2.z * detInv * P4.z
    nv * P4.z        field.fp2Mul(G.g01, P2.z, detInv)
    field.fp2Mul(G.g01, G.g01, P4.z)
    field.fp2Neg(G.g01, G.g01)
    }

    static public func verifyTwoTorsion(field: GfField, K1_2: ThetaCouplePoint, K2_2: ThetaCouplePoint, E12: ThetaCoupleCurve): Int64 {
    if ((EcOps.isZero(K1_2.P1) | EcOps.isZero(K1_2.P2)            | EcOps.isZero(K2_2.P1) | EcOps.isZero(K2_2.P2)) != 0) {
        return 0
    }
    if ((EcOps.isEqual(field, K1_2.P1, K2_2.P1) | EcOps.isEqual(field, K1_2.P2, K2_2.P2)) != 0) {
        return 0
    }
    let O1: ThetaCouplePoint = ThetaCouplePoint()
    let O2: ThetaCouplePoint = ThetaCouplePoint()
    HdOps.doubleCouplePoint(O1, K1_2, E12)
    HdOps.doubleCouplePoint(O2, K2_2, E12)
    if ((EcOps.isZero(O1.P1) & EcOps.isZero(O1.P2)            & EcOps.isZero(O2.P1) & EcOps.isZero(O2.P2)) == 0) {
        return 0
    }
    return 1
    }

    static public func actionByTranslation(field: GfField, Gi: Array<TranslationMatrix>, K1_4: ThetaCouplePoint, K2_4: ThetaCouplePoint, E12: ThetaCoupleCurve): Int64 {
    // [2] K1_4 and [2] K2_4 — 2-torsion below the 4-torsion.
    torsion.        ThetaCouplePoint K1_2 = new ThetaCouplePoint()
    let K2_2: ThetaCouplePoint = ThetaCouplePoint()
    HdOps.doubleCouplePoint(K1_2, K1_4, E12)
    HdOps.doubleCouplePoint(K2_2, K2_4, E12)
    if (verifyTwoTorsion(field, K1_2, K2_2, E12) == 0) {
        return 0
    }
    Fp2[] inverses = new Fp2[]{
            Fp2.zero(), Fp2.zero(), Fp2.zero(), Fp2.zero(),
            Fp2.zero(), Fp2.zero(), Fp2.zero(), Fp2.zero()
        }
    zAndDet(field, inverses[0], inverses[4], K1_4.P1, K1_2.P1)
    zAndDet(field, inverses[1], inverses[5], K1_4.P2, K1_2.P2)
    zAndDet(field, inverses[2], inverses[6], K2_4.P1, K2_2.P1)
    zAndDet(field, inverses[3], inverses[7], K2_4.P2, K2_2.P2)
    field.fp2BatchedInv(inverses, 8)
    if (Fp2.isZero(inverses[0]) != 0) {
        return 0
    }
    computeTranslationMatrix(field, Gi[0], K1_4.P1, K1_2.P1, inverses[0], inverses[4])
    computeTranslationMatrix(field, Gi[1], K1_4.P2, K1_2.P2, inverses[1], inverses[5])
    computeTranslationMatrix(field, Gi[2], K2_4.P1, K2_2.P1, inverses[2], inverses[6])
    computeTranslationMatrix(field, Gi[3], K2_4.P2, K2_2.P2, inverses[3], inverses[7])
    return 1
    }

    static public func gluingChangeOfBasis(field: GfField, M: BasisChangeMatrix, K1_4: ThetaCouplePoint, K2_4: ThetaCouplePoint, E12: ThetaCoupleCurve): Int64 {
    TranslationMatrix[] Gi = new TranslationMatrix[]{
            new TranslationMatrix(), new TranslationMatrix(),
            new TranslationMatrix(), new TranslationMatrix()
        }
    if (actionByTranslation(field, Gi, K1_4, K2_4, E12) == 0) {
        return 0
    }
    let t001: Fp2 = Fp2.zero(), t101 = Fp2.zero()
    let t002: Fp2 = Fp2.zero(), t102 = Fp2.zero()
    let tmp: Fp2 = Fp2.zero()
    // First-column products for M11·M21 and M12·M22.
    M12·M22.        field.fp2Mul(t001, Gi[0].g00, Gi[2].g00)
    field.fp2Mul(tmp, Gi[0].g01, Gi[2].g10)
    field.fp2Add(t001, t001, tmp)
    field.fp2Mul(t101, Gi[0].g10, Gi[2].g00)
    field.fp2Mul(tmp, Gi[0].g11, Gi[2].g10)
    field.fp2Add(t101, t101, tmp)
    field.fp2Mul(t002, Gi[1].g00, Gi[3].g00)
    field.fp2Mul(tmp, Gi[1].g01, Gi[3].g10)
    field.fp2Add(t002, t002, tmp)
    field.fp2Mul(t102, Gi[1].g10, Gi[3].g00)
    field.fp2Mul(tmp, Gi[1].g11, Gi[3].g10)
    field.fp2Add(t102, t102, tmp)
    // First row of M: traces of the four 4-torsion translation actions.
    actions.        Fp2.setOne(M.m[0][0])
    field.fp2Mul(tmp, t001, t002)
    field.fp2Add(M.m[0][0], M.m[0][0], tmp)
    field.fp2Mul(tmp, Gi[2].g00, Gi[3].g00)
    field.fp2Add(M.m[0][0], M.m[0][0], tmp)
    field.fp2Mul(tmp, Gi[0].g00, Gi[1].g00)
    field.fp2Add(M.m[0][0], M.m[0][0], tmp)
    field.fp2Mul(M.m[0][1], t001, t102)
    field.fp2Mul(tmp, Gi[2].g00, Gi[3].g10)
    field.fp2Add(M.m[0][1], M.m[0][1], tmp)
    field.fp2Mul(tmp, Gi[0].g00, Gi[1].g10)
    field.fp2Add(M.m[0][1], M.m[0][1], tmp)
    field.fp2Mul(M.m[0][2], t101, t002)
    field.fp2Mul(tmp, Gi[2].g10, Gi[3].g00)
    field.fp2Add(M.m[0][2], M.m[0][2], tmp)
    field.fp2Mul(tmp, Gi[0].g10, Gi[1].g00)
    field.fp2Add(M.m[0][2], M.m[0][2], tmp)
    field.fp2Mul(M.m[0][3], t101, t102)
    field.fp2Mul(tmp, Gi[2].g10, Gi[3].g10)
    field.fp2Add(M.m[0][3], M.m[0][3], tmp)
    field.fp2Mul(tmp, Gi[0].g10, Gi[1].g10)
    field.fp2Add(M.m[0][3], M.m[0][3], tmp)
    // Second row: action of (0, K2_4.P2).
    K2_4.P2).        for (int col = 0
    col < 4
    col++)        {
            int otherCol = col ^ 1;
            field.fp2Mul(tmp, Gi[3].g01, M.m[0][otherCol]);
            field.fp2Mul(M.m[1][col],
                (col & 1) == 0 ? Gi[3].g00 : Gi[3].g10, M.m[0][col & ~1]);
            field.fp2Add(M.m[1][col], M.m[1][col], tmp);
            // Same shape as the row-1 cases in the C reference: for col = 0:
            //   M[1][0] = Gi[3].g00 * M[0][0] + Gi[3].g01 * M[0][1]
            // for col = 1:
            //   M[1][1] = Gi[3].g10 * M[0][0] + Gi[3].g11 * M[0][1]
            // for col = 2:
            //   M[1][2] = Gi[3].g00 * M[0][2] + Gi[3].g01 * M[0][3]
            // for col = 3:
            //   M[1][3] = Gi[3].g10 * M[0][2] + Gi[3].g11 * M[0][3]
        }
    // The above loop is wrong for the odd columns. Rewrite row 1 explicitly
    // to match the C reference exactly.
    // Third row: action of (K1_4.P1, 0).
    // Fourth row: action of (K1_4.P1, K2_4.P2).
    plicitlyexactly.        field.fp2Mul(tmp, Gi[3].g01, M.m[0][1]);        field.fp2Mul(M.m[1][0], Gi[3].g00, M.m[0][0]);        field.fp2Add(M.m[1][0], M.m[1][0], tmp);        field.fp2Mul(tmp, Gi[3].g11, M.m[0][1]);        field.fp2Mul(M.m[1][1], Gi[3].g10, M.m[0][0]);        field.fp2Add(M.m[1][1], M.m[1][1], tmp);        field.fp2Mul(tmp, Gi[3].g01, M.m[0][3]);        field.fp2Mul(M.m[1][2], Gi[3].g00, M.m[0][2]);        field.fp2Add(M.m[1][2], M.m[1][2], tmp);        field.fp2Mul(tmp, Gi[3].g11, M.m[0][3]);        field.fp2Mul(M.m[1][3], Gi[3].g10, M.m[0][2]);        field.fp2Add(M.m[1][3], M.m[1][3], tmp);4.P1, 0).        field.fp2Mul(tmp, Gi[0].g01, M.m[0][2]);        field.fp2Mul(M.m[2][0], Gi[0].g00, M.m[0][0]);        field.fp2Add(M.m[2][0], M.m[2][0], tmp);        field.fp2Mul(tmp, Gi[0].g01, M.m[0][3]);        field.fp2Mul(M.m[2][1], Gi[0].g00, M.m[0][1]);        field.fp2Add(M.m[2][1], M.m[2][1], tmp);        field.fp2Mul(tmp, Gi[0].g11, M.m[0][2]);        field.fp2Mul(M.m[2][2], Gi[0].g10, M.m[0][0]);        field.fp2Add(M.m[2][2], M.m[2][2], tmp);        field.fp2Mul(tmp, Gi[0].g11, M.m[0][3]);        field.fp2Mul(M.m[2][3], Gi[0].g10, M.m[0][1]);        field.fp2Add(M.m[2][3], M.m[2][3], tmp);K2_4.P2).        field.fp2Mul(tmp, Gi[0].g01, M.m[1][2]);        field.fp2Mul(M.m[3][0], Gi[0].g00, M.m[1][0]);        field.fp2Add(M.m[3][0], M.m[3][0], tmp);        field.fp2Mul(tmp, Gi[0].g01, M.m[1][3]);        field.fp2Mul(M.m[3][1], Gi[0].g00, M.m[1][1]);        field.fp2Add(M.m[3][1], M.m[3][1], tmp);        field.fp2Mul(tmp, Gi[0].g11, M.m[1][2]);        field.fp2Mul(M.m[3][2], Gi[0].g10, M.m[1][0]);        field.fp2Add(M.m[3][2], M.m[3][2], tmp);        field.fp2Mul(tmp, Gi[0].g11, M.m[1][3]);        field.fp2Mul(M.m[3][3], Gi[0].g10, M.m[1][1]);        field.fp2Add(M.m[3][3], M.m[3][3], tmp);        return 1
    }

    static public func gluingCompute(field: GfField, out: ThetaGluing, E12: ThetaCoupleCurve, xyK1_8: ThetaCoupleJacPoint, xyK2_8: ThetaCoupleJacPoint, verify: Bool): Int64 {
    ThetaCoupleJacPoint.copy(out.xyK1_8, xyK1_8)
    // Copy E12 into out.domain.
    .domain.        org.bouncycastle.pqc.crypto.sqisign.EcCurve.copy(out.domain.E1, E12.E1)
    org.bouncycastle.pqc.crypto.sqisign.EcCurve.copy(out.domain.E2, E12.E2)
    // [2] xyK1_8 and [2] xyK2_8 — the 4-torsion below the kernel.
    e kernel.        ThetaCoupleJacPoint xyK1_4 = new ThetaCoupleJacPoint()
    let xyK2_4: ThetaCoupleJacPoint = ThetaCoupleJacPoint()
    HdOps.doubleCoupleJacPoint(xyK1_4, xyK1_8, E12)
    HdOps.doubleCoupleJacPoint(xyK2_4, xyK2_8, E12)
    // Convert to (X : Z).
    (X : Z).        ThetaCouplePoint K1_8 = new ThetaCouplePoint()
    let K2_8: ThetaCouplePoint = ThetaCouplePoint()
    let K1_4: ThetaCouplePoint = ThetaCouplePoint()
    let K2_4: ThetaCouplePoint = ThetaCouplePoint()
    HdOps.coupleJacToXz(field, K1_8, xyK1_8)
    HdOps.coupleJacToXz(field, K2_8, xyK2_8)
    HdOps.coupleJacToXz(field, K1_4, xyK1_4)
    HdOps.coupleJacToXz(field, K2_4, xyK2_4)
    if (gluingChangeOfBasis(field, out.M, K1_4, K2_4, E12) == 0) {
        return 0
    }
    let TT1: ThetaPoint = ThetaPoint()
    let TT2: ThetaPoint = ThetaPoint()
    ThetaIsogenyOps.baseChange(field, TT1, out, K1_8)
    ThetaIsogenyOps.baseChange(field, TT2, out, K2_8)
    ThetaOps.toSquaredTheta(field, TT1, TT1)
    ThetaOps.toSquaredTheta(field, TT2, TT2)
    if ((Fp2.isZero(TT1.t) & Fp2.isZero(TT2.t)) == 0) {
        return 0
    }
    if ((Fp2.isZero(TT1.x) | Fp2.isZero(TT2.x)            | Fp2.isZero(TT1.y) | Fp2.isZero(TT2.z) | Fp2.isZero(TT1.z)) != 0) {
        return 0
    }
    // Codomain: (Ax : Bx : Az : 0)
    // Precomputation vector for evaluation
    // imageK1_8 = (x : x : y : y) compact form
    : Az : 0)        field.fp2Mul(out.codomain.x, TT1.x, TT2.x);        field.fp2Mul(out.codomain.y, TT1.y, TT2.x);        field.fp2Mul(out.codomain.z, TT1.x, TT2.z);        Fp2.setZero(out.codomain.t);aluation        field.fp2Mul(out.precomputation.x, TT1.y, TT2.z);        Fp2.copy(out.precomputation.y, out.codomain.z);        Fp2.copy(out.precomputation.z, out.codomain.y);        Fp2.setZero(out.precomputation.t);pact form        field.fp2Mul(out.imageK1_8.x, TT1.x, out.precomputation.x);        field.fp2Mul(out.imageK1_8.y, TT1.z, out.precomputation.z);        if (verify)        {
            Fp2 t1 = Fp2.zero(), t2 = Fp2.zero();
            field.fp2Mul(t1, TT1.y, out.precomputation.y);
            if (Fp2.isEqual(out.imageK1_8.x, t1) == 0)
            {
                return 0;
            }
            field.fp2Mul(t1, TT2.x, out.precomputation.x);
            field.fp2Mul(t2, TT2.z, out.precomputation.z);
            if (Fp2.isEqual(t2, t1) == 0)
            {
                return 0;
            }
        }
    ThetaOps.hadamard(field, out.codomain, out.codomain);        return 1
    }

}