// ThetaIsogenyOps.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.ThetaIsogenyOps
// 模块: bouncycastle::pqc::crypto::sqisign

class once {

    static public func chooseIndexThetaPoint(res: Fp2, ind: Int64, T: ThetaPoint) {
    match (ind % 4)        {
            case 0: Fp2.copy(res, T.x); break;
            case 1: Fp2.copy(res, T.y); break;
            case 2: Fp2.copy(res, T.z); break;
            case 3: Fp2.copy(res, T.t) {
    }
    }

    static public func applyIsomorphismGeneral(field: GfField, res: ThetaPoint, M: BasisChangeMatrix, P: ThetaPoint, PtNotZero: Bool) {
    let x1: Fp2 = Fp2.zero()
    let tx: Fp2 = Fp2.zero(), ty = Fp2.zero()
    let tz: Fp2 = Fp2.zero(), tt = Fp2.zero()
    field.fp2Mul(tx, P.x, M.m[0][0])
    field.fp2Mul(x1, P.y, M.m[0][1])
    field.fp2Add(tx, tx, x1)
    field.fp2Mul(x1, P.z, M.m[0][2])
    field.fp2Add(tx, tx, x1)
    field.fp2Mul(ty, P.x, M.m[1][0])
    field.fp2Mul(x1, P.y, M.m[1][1])
    field.fp2Add(ty, ty, x1)
    field.fp2Mul(x1, P.z, M.m[1][2])
    field.fp2Add(ty, ty, x1)
    field.fp2Mul(tz, P.x, M.m[2][0])
    field.fp2Mul(x1, P.y, M.m[2][1])
    field.fp2Add(tz, tz, x1)
    field.fp2Mul(x1, P.z, M.m[2][2])
    field.fp2Add(tz, tz, x1)
    field.fp2Mul(tt, P.x, M.m[3][0])
    field.fp2Mul(x1, P.y, M.m[3][1])
    field.fp2Add(tt, tt, x1)
    field.fp2Mul(x1, P.z, M.m[3][2])
    field.fp2Add(tt, tt, x1)
    if (PtNotZero)        {
            field.fp2Mul(x1, P.t, M.m[0][3]);
            field.fp2Add(tx, tx, x1);
            field.fp2Mul(x1, P.t, M.m[1][3]);
            field.fp2Add(ty, ty, x1);
            field.fp2Mul(x1, P.t, M.m[2][3]);
            field.fp2Add(tz, tz, x1);
            field.fp2Mul(x1, P.t, M.m[3][3]);
            field.fp2Add(tt, tt, x1) {
    }
    Fp2.copy(res.x, tx)
    Fp2.copy(res.y, ty)
    Fp2.copy(res.z, tz)
    Fp2.copy(res.t, tt)
    }

    static public func applyIsomorphism(field: GfField, res: ThetaPoint, M: BasisChangeMatrix, P: ThetaPoint) {
    applyIsomorphismGeneral(field, res, M, P, true)
    }

    static public func baseChangeMatrixMultiplication(field: GfField, res: BasisChangeMatrix, M1: BasisChangeMatrix, M2: BasisChangeMatrix) {
    let tmp: BasisChangeMatrix = BasisChangeMatrix()
    let sum: Fp2 = Fp2.zero()
    let mik: Fp2 = Fp2.zero()
    let mkj: Fp2 = Fp2.zero()
    for (i in 0..4) {
        for (j in 0..4) {
            Fp2.setZero(sum)
            for (k in 0..4) {
                Fp2.copy(mik, M1.m[i][k])
                Fp2.copy(mkj, M2.m[k][j])
                field.fp2Mul(mik, mik, mkj)
                field.fp2Add(sum, sum, mik)
            }
            Fp2.copy(tmp.m[i][j], sum)
        }
    }
    BasisChangeMatrix.copy(res, tmp)
    }

    static public func baseChange(field: GfField, out: ThetaPoint, phi: ThetaGluing, T: ThetaCouplePoint) {
    let nullPoint: ThetaPoint = ThetaPoint()
    field.fp2Mul(nullPoint.x, T.P1.x, T.P2.x)
    field.fp2Mul(nullPoint.y, T.P1.x, T.P2.z)
    field.fp2Mul(nullPoint.z, T.P2.x, T.P1.z)
    field.fp2Mul(nullPoint.t, T.P1.z, T.P2.z)
    applyIsomorphism(field, out, phi.M, nullPoint)
    }

}