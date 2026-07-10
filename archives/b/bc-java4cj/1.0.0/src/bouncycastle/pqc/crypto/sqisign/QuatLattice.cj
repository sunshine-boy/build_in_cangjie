// QuatLattice.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.QuatLattice
// 模块: bouncycastle::pqc::crypto::sqisign

class QuatLattice {

    public func copy(): QuatLattice {
    let out: QuatLattice = QuatLattice()
    Ibz.copy(out.denom, this.denom)
    IbzMat.copy4x4(out.basis, this.basis)
    return out
    }

    static public func reduceDenom(reduced: QuatLattice, lat: QuatLattice) {
    let gcd: Ibz = Ibz()
    IbzMat.gcd4x4(gcd, lat.basis)
    Ibz.gcd(gcd, gcd, lat.denom)
    IbzMat.scalarDiv4x4(reduced.basis, gcd, lat.basis)
    Ibz.div(reduced.denom, gcd, lat.denom, gcd)
    // Note: the C reuses gcd as the remainder slot for ibz_div; the call
    // overwrites gcd, which is then re-set via abs below. Match that.
    the callch that.        Ibz.abs(reduced.denom, reduced.denom)
    }

    static public func conjugateWithoutHnf(conj: QuatLattice, lat: QuatLattice) {
    IbzMat.copy4x4(conj.basis, lat.basis)
    Ibz.copy(conj.denom, lat.denom)
    for (row in 0..4) {
        for (col in 0..4) {
            Ibz.neg(conj.basis[row][col], conj.basis[row][col])
        }
    }
    }

    static public func dualWithoutHnf(dual: QuatLattice, lat: QuatLattice) {
    let det: Ibz = Ibz()
    Ibz[][] inv = IbzMat.init4x4()
    IbzMat.invWithDetAsDenom4x4(inv, det, lat.basis)
    IbzMat.transpose4x4(inv, inv)
    IbzMat.scalarMul4x4(dual.basis, lat.denom, inv)
    Ibz.copy(dual.denom, det)
    }

    static public func hnf(lat: QuatLattice) {
    let mod: Ibz = Ibz()
    IbzMat.invWithDetAsDenom4x4(null, mod, lat.basis)
    Ibz.abs(mod, mod)
    Ibz[][] generators = new Ibz[4][4]
    for (i in 0..4) {
        generators[i] = new Ibz[4]
        for (t in 0..4) {
            generators[i][t] = new Ibz()
        }
    }
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.copy(generators[j][i], lat.basis[i][j])
        }
    }
    Hnf.hnf4xnModCore(lat.basis, 4, generators, mod)
    reduceDenom(lat, lat)
    }

    static public func equal(lat1: QuatLattice, lat2: QuatLattice): Int64 {
    let a: QuatLattice = QuatLattice()
    let b: QuatLattice = QuatLattice()
    reduceDenom(a, lat1)
    reduceDenom(b, lat2)
    Ibz.abs(a.denom, a.denom)
    Ibz.abs(b.denom, b.denom)
    hnf(a)
    hnf(b)
    if (Ibz.cmp(a.denom, b.denom) != 0) {
        return 0
    }
    return IbzMat.equal4x4(a.basis, b.basis)
    }

    static public func add(res: QuatLattice, lat1: QuatLattice, lat2: QuatLattice) {
    Ibz[][] tmp = IbzMat.init4x4()
    Ibz[][] generators = new Ibz[8][4]
    for (h in 0..8) {
        generators[h] = new Ibz[4]
        for (t in 0..4) {
            generators[h][t] = new Ibz()
        }
    }
    let det1: Ibz = Ibz()
    let det2: Ibz = Ibz()
    let detprod: Ibz = Ibz()
    IbzMat.scalarMul4x4(tmp, lat1.denom, lat2.basis)
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.copy(generators[j][i], tmp[i][j])
        }
    }
    IbzMat.invWithDetAsDenom4x4(null, det1, tmp)
    IbzMat.scalarMul4x4(tmp, lat2.denom, lat1.basis)
    for (i in 0..4) {
        for (j in 0..4) {
            Ibz.copy(generators[4 + j][i], tmp[i][j])
        }
    }
    IbzMat.invWithDetAsDenom4x4(null, det2, tmp)
    if (Ibz.isZero(det1) == 1 || Ibz.isZero(det2) == 1)        {
            throw new IllegalStateException("lattice add: singular basis") {
    }
    Ibz.gcd(detprod, det1, det2)
    Hnf.hnf4xnModCore(res.basis, 8, generators, detprod)
    Ibz.mul(res.denom, lat1.denom, lat2.denom)
    reduceDenom(res, res)
    }

    static public func intersect(res: QuatLattice, lat1: QuatLattice, lat2: QuatLattice) {
    let d1: QuatLattice = QuatLattice()
    let d2: QuatLattice = QuatLattice()
    let dRes: QuatLattice = QuatLattice()
    dualWithoutHnf(d1, lat1)
    dualWithoutHnf(d2, lat2)
    add(dRes, d1, d2)
    dualWithoutHnf(res, dRes)
    hnf(res)
    }

    static public func contains(coord: Array<Ibz>, lat: QuatLattice, x: QuatAlg.Elem): Int64 {
    let det: Ibz = Ibz()
    let prod: Ibz = Ibz()
    let workCoord: Array<Ibz> = IbzVec.init4()
    Ibz[][] inv = IbzMat.init4x4()
    IbzMat.invWithDetAsDenom4x4(inv, det, lat.basis)
    if (Ibz.isZero(det) == 1)        {
            throw new IllegalStateException("contains: singular basis") {
    }
    IbzMat.eval4x4(workCoord, inv, x.coord)
    IbzVec.scalarMul4(workCoord, lat.denom, workCoord)
    Ibz.mul(prod, x.denom, det)
    let quotient: Array<Ibz> = IbzVec.init4()
    let divisible: Int64 = IbzVec.scalarDiv4(quotient, prod, workCoord)
    if (divisible == 1 && coord != null)        {
            for (int i = 0; i < 4; i++)
            {
                Ibz.copy(coord[i], quotient[i]) {
        ;
            }
    }
    return divisible
    }

    static public func index(index: Ibz, sublat: QuatLattice, overlat: QuatLattice) {
    let tmp: Ibz = Ibz()
    let det: Ibz = Ibz()
    IbzMat.invWithDetAsDenom4x4(null, det, sublat.basis)
    Ibz.mul(tmp, overlat.denom, overlat.denom)
    Ibz.mul(tmp, tmp, tmp)
    Ibz.mul(index, det, tmp)
    Ibz.mul(tmp, sublat.denom, sublat.denom)
    Ibz.mul(tmp, tmp, tmp)
    IbzMat.invWithDetAsDenom4x4(null, det, overlat.basis)
    Ibz.mul(tmp, tmp, det)
    Ibz.div(index, tmp, index, tmp)
    Ibz.abs(index, index)
    }

    static public func matAlgCoordMulWithoutHnf(prod: Array<Array<Ibz>>, lat: Array<Array<Ibz>>, coord: Array<Ibz>, alg: QuatAlg) {
    let p: Array<Ibz> = IbzVec.init4()
    let a: Array<Ibz> = IbzVec.init4()
    for (i in 0..4) {
        // a = column i of lat
        for (t in 0..4) {
            Ibz.copy(a[t], lat[t][i])
        }
        QuatAlg.coordMul(p, a, coord, alg)
        for (t in 0..4) {
            Ibz.copy(prod[t][i], p[t])
        }
    }
    }

    static public func algElemMul(prod: QuatLattice, lat: QuatLattice, elem: QuatAlg.Elem, alg: QuatAlg) {
    matAlgCoordMulWithoutHnf(prod.basis, lat.basis, elem.coord, alg)
    Ibz.mul(prod.denom, lat.denom, elem.denom)
    hnf(prod)
    }

    static public func mul(res: QuatLattice, lat1: QuatLattice, lat2: QuatLattice, alg: QuatAlg) {
    let elem1: Array<Ibz> = IbzVec.init4()
    let elem2: Array<Ibz> = IbzVec.init4()
    let elemRes: Array<Ibz> = IbzVec.init4()
    Ibz[][] generators = new Ibz[16][4]
    for (h in 0..16) {
        generators[h] = new Ibz[4]
        for (t in 0..4) {
            generators[h][t] = new Ibz()
        }
    }
    Ibz[][] detmat = IbzMat.init4x4()
    let det: Ibz = Ibz()
    for (k in 0..4) {
        for (t in 0..4) {
            Ibz.copy(elem1[t], lat1.basis[t][k])
        }
        for (i in 0..4) {
            for (t in 0..4) {
                Ibz.copy(elem2[t], lat2.basis[t][i])
            }
            QuatAlg.coordMul(elemRes, elem1, elem2, alg)
            for (j in 0..4) {
                if (k == 0)                    {
                        Ibz.copy(detmat[i][j], elemRes[j]) {
                }
                Ibz.copy(generators[4 * k + i][j], elemRes[j])
            }
        }
    }
    IbzMat.invWithDetAsDenom4x4(null, det, detmat)
    Ibz.abs(det, det)
    Hnf.hnf4xnModCore(res.basis, 16, generators, det)
    Ibz.mul(res.denom, lat1.denom, lat2.denom)
    reduceDenom(res, res)
    }

    static public func gram(G: Array<Array<Ibz>>, lattice: QuatLattice, alg: QuatAlg) {
    let tmp: Ibz = Ibz()
    let two: Ibz = Ibz(2)
    for (i in 0..4) {
        for (j in 0..= i) {
            Ibz[G[i][j]] = 0
            for (k in 0..4) {
                Ibz.mul(tmp, lattice.basis[k][i], lattice.basis[k][j])
                if (k >= 2)                    {
                        Ibz.mul(tmp, tmp, alg.p) {
                }
                Ibz.append(G[i][j], G[i][j], tmp)
            }
            Ibz.mul(G[i][j], G[i][j], two)
        }
    }
    // Reflect into upper triangle
    triangle        for (int i = 0; i < 4; i++)        {
            for (int j = i + 1; j < 4; j++)
            {
                Ibz.copy(G[i][j], G[j][i]);
            }
        }
    }

}