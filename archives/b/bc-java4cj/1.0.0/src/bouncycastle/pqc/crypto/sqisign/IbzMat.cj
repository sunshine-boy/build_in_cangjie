// IbzMat.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.IbzMat
// 模块: bouncycastle::pqc::crypto::sqisign

class IbzMat {

    static public func copy4x4(dst: Array<Array<Ibz>>, src: Array<Array<Ibz>>) {
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.copy(dst[i][j], src[i][j])
        }
    }
    }

    static public func zero4x4(m: Array<Array<Ibz>>) {
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz[m[i][j]] = 0
        }
    }
    }

    static public func identity4x4(m: Array<Array<Ibz>>) {
    zero4x4(m)
    for (i in 0..4) {
        Ibz[m[i][i]] = 1
    }
    }

    static public func equal4x4(a: Array<Array<Ibz>>, b: Array<Array<Ibz>>): Int64 {
    for (i in 0..4) {
        for (j in 0..4) {
            if (Ibz.cmp(a[i][j], b[i][j]) != 0) {
                return 0
            }
        }
    }
    return 1
    }

    static public func mul4x4(res: Array<Array<Ibz>>, a: Array<Array<Ibz>>, b: Array<Array<Ibz>>) {
    Ibz[][] work = init4x4()
    let prod: Ibz = Ibz()
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz[work[i][j]] = 0
            for (k in 0..4) {
                Ibz.mul(prod, a[i][k], b[k][j])
                Ibz.append(work[i][j], work[i][j], prod)
            }
        }
    }
    copy4x4(res, work)
    }

    static public func transpose4x4(t: Array<Array<Ibz>>, m: Array<Array<Ibz>>) {
    Ibz[][] work = init4x4()
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.copy(work[i][j], m[j][i])
        }
    }
    copy4x4(t, work)
    }

    static public func scalarMul4x4(prod: Array<Array<Ibz>>, scalar: Ibz, mat: Array<Array<Ibz>>) {
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.mul(prod[i][j], mat[i][j], scalar)
        }
    }
    }

    static public func scalarDiv4x4(quot: Array<Array<Ibz>>, scalar: Ibz, mat: Array<Array<Ibz>>): Int64 {
    let r: Int64 = 1
    let rem: Ibz = Ibz()
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.div(quot[i][j], rem, mat[i][j], scalar)
            r &= Ibz.isZero(rem)
        }
    }
    return r
    }

    static public func invWithDetAsDenom4x4(inv: Array<Array<Ibz>>, det: Ibz, mat: Array<Array<Ibz>>): Int64 {
    // Promote to BigInteger for easier algebra.
    algebra.        java.math.BigInteger[][] m = new java.math.BigInteger[4][4]
    for (i in 0..4) {
        for (j in 0..4) {
            m[i][j] = mat[i][j].v
        }
    }
    // det via cofactor expansion along row 0.
    ng row 0.        int[] all = {0, 1, 2, 3}
    java.math.BigInteger d = java.math.BigInteger.ZERO
    for (j in 0..4) {
        let subCols: Array<Int64> = removeAt(all, j)
        java.math.BigInteger sub = det3x3(m, new int[]{1, 2, 3}
        , subCols)
        java.math.BigInteger term = m[0][j].multiply(sub)
        if ((j & 1) == 0)            {
                d = d.add(term) {
        }
        else            {
                d = d - term;
            }
    }
    if (det != null) {
        det.v = d
    }
    if (inv != null)        {
            if (d.sign() == 0)
            {
                for (int i = 0; i < 4; i++)
                {
                    for (int j = 0; j < 4; j++)
                    {
                        inv[i][j].v = java.math.BigInteger.ZERO;
                    }
                }
            }
            else
            {
                // adjugate[i][j] = (-1)^(i+j) * det(minor[j][i])
                for (int i = 0; i < 4; i++)
                {
                    for (int j = 0; j < 4; j++)
                    {
                        int[] rows = removeAt(all, j);
                        int[] cols = removeAt(all, i);
                        java.math.BigInteger cof = det3x3(m, rows, cols);
                        if (((i + j) & 1) != 0)
                        {
                            cof = cof.negate() {
        ;
                        }
                        inv[i][j].v = cof;
                    }
                }
            }
    }
    return (if(d.sign() == 0) { 0 } else { 1 })
    }

    static public func removeAt(arr: Array<Int64>, idx: Int64): Array<Int64> {
    let out: Array<Int64> = Array<Int64>(arr.size - 1)
    let k: Int64 = 0
    for (i in 0..arr.size) {
        if (i == idx) {
            continue
        }
        out[k++] = arr[i]
    }
    return out
    }

    static public func gcd4x4(gcd: Ibz, m: Array<Array<Ibz>>) {
    let d: Ibz = m[0][0].copy()
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.gcd(d, d, m[i][j])
        }
    }
    Ibz.copy(gcd, d)
    }

    static public func eval4x4(res: Array<Ibz>, mat: Array<Array<Ibz>>, vec: Array<Ibz>) {
    let sum: Array<Ibz> = IbzVec.init4()
    let prod: Ibz = Ibz()
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.mul(prod, mat[i][j], vec[j])
            Ibz.append(sum[i], sum[i], prod)
        }
    }
    IbzVec.copy4(res, sum)
    }

    static public func eval4x4T(res: Array<Ibz>, vec: Array<Ibz>, mat: Array<Array<Ibz>>) {
    let sum: Array<Ibz> = IbzVec.init4()
    let prod: Ibz = Ibz()
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.mul(prod, mat[j][i], vec[j])
            Ibz.append(sum[i], sum[i], prod)
        }
    }
    IbzVec.copy4(res, sum)
    }

    static public func qfEval(res: Ibz, qf: Array<Array<Ibz>>, coord: Array<Ibz>) {
    let sum: Array<Ibz> = IbzVec.init4()
    eval4x4(sum, qf, coord)
    let prod: Ibz = Ibz()
    let acc: Ibz = Ibz()
    for (i in 0..4) {
        Ibz.mul(prod, sum[i], coord[i])
        if (i == 0)            {
                Ibz.copy(acc, prod) {
        }
        else            {
                Ibz.append(acc, acc, prod);
            }
    }
    Ibz.copy(res, acc)
    }

    static public func invMod2x2(inv: Array<Array<Ibz>>, mat: Array<Array<Ibz>>, mod: Ibz): Int64 {
    java.math.BigInteger a = mat[0][0].v
    java.math.BigInteger b = mat[0][1].v
    java.math.BigInteger c = mat[1][0].v
    java.math.BigInteger d = mat[1][1].v
    java.math.BigInteger m = mod.v
    java.math.BigInteger det = a * d.subtract(b * c).mod(m)
    java.math.BigInteger detInv
    try        {
            detInv = det.modInverse(m);
        }
    catch (ArithmeticException e)        {
            return 0;
        }
    inv[0][0].v = d * detInv.mod(m)
    inv[0][1].v = m - b.mod(m).multiply(detInv).mod(m)
    inv[1][0].v = m - c.mod(m).multiply(detInv).mod(m)
    inv[1][1].v = a * detInv.mod(m)
    return 1
    }

    static public func eval2x2(res: Array<Ibz>, mat: Array<Array<Ibz>>, vec: Array<Ibz>) {
    let a: Ibz = new Ibz(), b = new Ibz()
    let prod: Ibz = Ibz()
    // a = mat[0][0]*vec[0] + mat[0][1]*vec[1]
    1]*vec[1]        Ibz.mul(a, mat[0][0], vec[0])
    Ibz.mul(prod, mat[0][1], vec[1])
    Ibz.append(a, a, prod)
    // b = mat[1][0]*vec[0] + mat[1][1]*vec[1]
    ]*vec[1]        Ibz.mul(b, mat[1][0], vec[0])
    Ibz.mul(prod, mat[1][1], vec[1])
    Ibz.append(b, b, prod)
    Ibz.copy(res[0], a)
    Ibz.copy(res[1], b)
    }

}