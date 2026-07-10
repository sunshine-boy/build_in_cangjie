// Hnf.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Hnf
// 模块: bouncycastle::pqc::crypto::sqisign

class Hnf {

    static public func linearCombination4Mod(lc: Array<Ibz>, coeffA: Ibz, vecA: Array<Ibz>, coeffB: Ibz, vecB: Array<Ibz>, mod: Ibz) {
    let prod: Ibz = Ibz()
    let sums: Array<Ibz> = IbzVec.init4()
    for (i in 0..4) {
        Ibz.mul(sums[i], coeffA, vecA[i])
        Ibz.mul(prod, coeffB, vecB[i])
        Ibz.append(sums[i], sums[i], prod)
        Ibz.centeredMod(sums[i], sums[i], mod)
    }
    IbzVec.copy4(lc, sums)
    }

    static public func copy4Mod(res: Array<Ibz>, vec: Array<Ibz>, mod: Ibz) {
    for (i in 0..4) {
        Ibz.centeredMod(res[i], vec[i], mod)
    }
    }

    static public func scalarMul4Mod(prod: Array<Ibz>, scalar: Ibz, vec: Array<Ibz>, mod: Ibz) {
    for (i in 0..4) {
        Ibz.mul(prod[i], vec[i], scalar)
        Ibz.mod(prod[i], prod[i], mod)
    }
    }

    static public func hnf4xnModCore(hnf: Array<Array<Ibz>>, n: Int64, generators: Array<Array<Ibz>>, mod: Ibz) {
    if (n <= 3)        {
            throw new IllegalArgumentException("hnf4xnModCore: need n > 3") {
    }
    if (Ibz.cmp(mod, Ibz.ZERO) <= 0)        {
            throw new IllegalArgumentException("hnf4xnModCore: modulus must be positive") {
    }
    Ibz[][] a = new Ibz[n][4]
    for (h in 0..n) {
        a[h] = new Ibz[4]
        for (t in 0..4) {
            a[h][t] = generators[h][t].copy()
        }
    }
    Ibz[][] w = new Ibz[4][]
    for (i in 0..4) {
        w[i] = IbzVec.init4()
    }
    let m: Ibz = mod.copy()
    let d: Ibz = Ibz()
    let u: Ibz = Ibz()
    let v: Ibz = Ibz()
    let r: Ibz = Ibz()
    let q: Ibz = Ibz()
    let coeff1: Ibz = Ibz()
    let coeff2: Ibz = Ibz()
    let c: Array<Ibz> = IbzVec.init4()
    let i: Int64 = 3
    let j: Int64 = n - 1
    let k: Int64 = n - 1
    while (i != -1)        {
            while (j != 0)
            {
                j = j - 1;
                if (Ibz.isZero(a[j][i]) != 1)
                {
                    Ibz.xgcdWithUNotZero(d, u, v, a[k][i], a[j][i]);
                    IbzVec.linearCombination4(c, u, a[k], v, a[j]);
                    Ibz.div(coeff1, r, a[k][i], d);
                    Ibz.div(coeff2, r, a[j][i], d);
                    Ibz.neg(coeff2, coeff2);
                    // Note: a[j] reads from a[j] and a[k]; build a temp.
                    Ibz[] newAj = IbzVec.init4();
                    linearCombination4Mod(newAj, coeff1, a[j], coeff2, a[k], m);
                    IbzVec.copy4(a[j], newAj);
                    // Now overwrite a[k] with c mod m.
                    copy4Mod(a[k], c, m);
                }
            }
            Ibz.xgcdWithUNotZero(d, u, v, a[k][i], m);
            scalarMul4Mod(w[i], u, a[k], m);
            if (Ibz.isZero(w[i][i]) == 1)
            {
                Ibz.copy(w[i][i], m);
            }
            for (int h = i + 1; h < 4; h++)
            {
                Ibz.divFloor(q, r, w[h][i], w[i][i]);
                Ibz.neg(q, q);
                IbzVec.linearCombination4(w[h], Ibz.ONE, w[h], q, w[i]);
            }
            Ibz.div(m, r, m, d);

            if (i != 0)
            {
                k = k - 1;
                i = i - 1;
                j = k;
                if (Ibz.isZero(a[k][i]) == 1)
                {
                    Ibz.copy(a[k][i], m) {
        }
            }
            else
            {
                k = k - 1;
                i = i - 1;
                j = k;
            }
    }
    // Build HNF result: hnf[i][j] = w[j][i]
    = w[j][i]        for (int jj = 0; jj < 4; jj++)        {
            for (int ii = 0; ii < 4; ii++)
            {
                Ibz.copy(hnf[ii][jj], w[jj][ii]);
            }
        }
    }

}