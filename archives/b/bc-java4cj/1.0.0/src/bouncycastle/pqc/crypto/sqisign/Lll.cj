// Lll.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Lll
// 模块: bouncycastle::pqc::crypto::sqisign

class Lll {

    static public func sym(m: Array<Array<Ibz>>, i: Int64, j: Int64): Ibz {
    return (if(i < j) { m[j][i] } else { m[i][j] })
    }

    static public func symSwap(m: Array<Array<Ibz>>, i: Int64, j: Int64, k: Int64, l: Int64) {
    // Swap m[max(i,j)][min(i,j)] with m[max(k,l)][min(k,l)].
    n(k,l)].        Ibz a = sym(m, i, j)
    let b: Ibz = sym(m, k, l)
    BigIntegerSwap(a, b)
    }

    static public func BigIntegerSwap(a: Ibz, b: Ibz) {
    java.math.BigInteger t = a.v
    a.v = b.v
    b.v = t
    }

    static public func core(G: Array<Array<Ibz>>, basis: Array<Array<Ibz>>) {
    Dpe[][] r = new Dpe[4][4]
    Dpe[][] u = new Dpe[4][4]
    let lovasz: Array<Dpe> = Array<Dpe>(4)
    for (i in 0..4) {
        lovasz[i] = new Dpe()
        for (j in 0..= i) {
            r[i][j] = new Dpe()
            u[i][j] = new Dpe()
        }
    }
    let deltaBar: Dpe = Dpe()
    Dpe.setD(deltaBar, DELTABAR)
    let Xf: Dpe = Dpe()
    let tmpF: Dpe = Dpe()
    let X: Ibz = Ibz()
    let tmpI: Ibz = Ibz()
    Dpe.setZ(r[0][0], G[0][0])
    let kappa: Int64 = 1
    while (kappa < 4)        {
            boolean done = false;
            while (!done)
            {
                // Recompute Choleski row κ.
                for (int j = 0; j <= kappa; j++)
                {
                    Dpe.setZ(r[kappa][j], G[kappa][j]);
                    for (int k = 0; k < j; k++)
                    {
                        Dpe.mul(tmpF, r[kappa][k], u[j][k]);
                        Dpe.sub(r[kappa][j], r[kappa][j], tmpF);
                    }
                    if (j < kappa)
                    {
                        Dpe.div(u[kappa][j], r[kappa][j], r[j][j]);
                    }
                }

                done = true;
                for (int i = kappa - 1; i >= 0; i--)
                {
                    if (Dpe.cmpD(u[kappa][i], ETABAR) > 0 || Dpe.cmpD(u[kappa][i], -ETABAR) < 0)
                    {
                        done = false;
                        Dpe[Xf] = u[kappa][i];
                        Dpe.round(Xf, Xf);
                        Dpe.getZ(X, Xf);

                        // basis[*][κ] ← basis[*][κ] − X·basis[*][i]
                        for (int jj = 0; jj < 4; jj++)
                        {
                            Ibz.mul(tmpI, X, basis[jj][i]);
                            Ibz.sub(basis[jj][kappa], basis[jj][kappa], tmpI);
                        }
                        // G[κ][κ] -= X·G[κ][i]
                        Ibz.mul(tmpI, X, G[kappa][i]);
                        Ibz.sub(G[kappa][kappa], G[kappa][kappa], tmpI);
                        // For all j: G_sym(κ, j) -= X·G_sym(i, j)
                        for (int jj = 0; jj < 4; jj++)
                        {
                            Ibz.mul(tmpI, X, sym(G, i, jj));
                            Ibz sKj = sym(G, kappa, jj);
                            Ibz.sub(sKj, sKj, tmpI);
                        }
                        // u[κ][j] -= Xf·u[i][j]
                        for (int jj = 0; jj < i; jj++)
                        {
                            Dpe.mul(tmpF, Xf, u[i][jj]);
                            Dpe.sub(u[kappa][jj], u[kappa][jj], tmpF);
                        }
                    }
                }
            }

            // Lovász test
            Dpe.setZ(lovasz[0], G[kappa][kappa]);
            for (int i = 1; i < kappa; i++)
            {
                Dpe.mul(tmpF, u[kappa][i - 1], r[kappa][i - 1]);
                Dpe.sub(lovasz[i], lovasz[i - 1], tmpF);
            }
            int swap;
            for (swap = kappa; swap > 0; swap--)
            {
                Dpe.mul(tmpF, deltaBar, r[swap - 1][swap - 1]);
                if (Dpe.cmp(tmpF, lovasz[swap - 1]) < 0)
                {
                    break;
                }
            }

            if (kappa != swap)
            {
                for (int jj = kappa; jj > swap; jj--)
                {
                    for (int i = 0; i < 4; i++)
                    {
                        BigIntegerSwap(basis[i][jj], basis[i][jj - 1]);
                        if (i == jj - 1)
                        {
                            BigIntegerSwap(G[i][i], G[jj][jj]);
                        }
                        else if (i != jj)
                        {
                            symSwap(G, i, jj, i, jj - 1);
                        }
                    }
                }
                for (int i = 0; i < swap; i++)
                {
                    Dpe[u[swap][i]] = u[kappa][i];
                    Dpe[r[swap][i]] = r[kappa][i];
                }
                Dpe.set(r[swap][swap], lovasz[swap]) {
        kappa = swap
        }
            kappa += 1
    }
    // Fill upper triangle of G from lower.
    om lower.        for (int i = 0; i < 4; i++)        {
            for (int j = i + 1; j < 4; j++)
            {
                Ibz.copy(G[i][j], G[j][i]);
            }
        }
    }

}