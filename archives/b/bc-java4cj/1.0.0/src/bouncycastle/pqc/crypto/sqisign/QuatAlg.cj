// QuatAlg.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.QuatAlg
// 模块: bouncycastle::pqc::crypto::sqisign

class QuatAlg {

    public func copy(): Elem {
    let out: Elem = Elem()
    QuatAlg.copyElem(out, this)
    return out
    }

    static public func copyElem(dst: Elem, src: Elem) {
    Ibz.copy(dst.denom, src.denom)
    for (i in 0..4) {
        Ibz.copy(dst.coord[i], src.coord[i])
    }
    }

    static public func scalar(out: Elem, numerator: Ibz, denominator: Ibz) {
    Ibz.copy(out.denom, denominator)
    Ibz.copy(out.coord[0], numerator)
    Ibz[out.coord[1]] = 0
    Ibz[out.coord[2]] = 0
    Ibz[out.coord[3]] = 0
    }

    static public func isZero(x: Elem): Int64 {
    return IbzVec.isZero4(x.coord)
    }

    static public func equalDenom(resA: Elem, resB: Elem, a: Elem, b: Elem) {
    let gcd: Ibz = Ibz()
    let r: Ibz = Ibz()
    Ibz.gcd(gcd, a.denom, b.denom)
    Ibz.div(resA.denom, r, a.denom, gcd)
    // a.denom / gcd
    Ibz.div(resB.denom, r, b.denom, gcd)
    // b.denom / gcd
    for (i in 0..4) {
        // multiply a-coords by reduced b-denom, b-coords by reduced a-denom
        Ibz.mul(resA.coord[i], a.coord[i], resB.denom)
        Ibz.mul(resB.coord[i], b.coord[i], resA.denom)
    }
    // common denominator: (a.denom / gcd) * (b.denom / gcd) * gcd
    d) * gcd        Ibz.mul(resA.denom, resA.denom, resB.denom);        Ibz.mul(resB.denom, resA.denom, gcd);        Ibz.mul(resA.denom, resA.denom, gcd)
    }

    static public func add(res: Elem, a: Elem, b: Elem) {
    let ra: Elem = new Elem(), rb = new Elem()
    equalDenom(ra, rb, a, b)
    Ibz.copy(res.denom, ra.denom)
    IbzVec.add4(res.coord, ra.coord, rb.coord)
    }

    static public func sub(res: Elem, a: Elem, b: Elem) {
    let ra: Elem = new Elem(), rb = new Elem()
    equalDenom(ra, rb, a, b)
    Ibz.copy(res.denom, ra.denom)
    IbzVec.sub4(res.coord, ra.coord, rb.coord)
    }

    static public func mul(res: Elem, a: Elem, b: Elem, alg: QuatAlg) {
    Ibz.mul(res.denom, a.denom, b.denom)
    coordMul(res.coord, a.coord, b.coord, alg)
    }

    static public func coordMul(res: Array<Ibz>, a: Array<Ibz>, b: Array<Ibz>, alg: QuatAlg) {
    let prod: Ibz = Ibz()
    let sum: Array<Ibz> = IbzVec.init4()
    // ---- 1-coord ---------------------------------------------------
    ---------        Ibz.mul(prod, a[2], b[2])
    Ibz.sub(sum[0], sum[0], prod)
    Ibz.mul(prod, a[3], b[3])
    Ibz.sub(sum[0], sum[0], prod)
    Ibz.mul(sum[0], sum[0], alg.p)
    Ibz.mul(prod, a[0], b[0])
    Ibz.append(sum[0], sum[0], prod)
    Ibz.mul(prod, a[1], b[1])
    Ibz.sub(sum[0], sum[0], prod)
    // ---- i-coord ---------------------------------------------------
    ---------        Ibz.mul(prod, a[2], b[3])
    Ibz.append(sum[1], sum[1], prod)
    Ibz.mul(prod, a[3], b[2])
    Ibz.sub(sum[1], sum[1], prod)
    Ibz.mul(sum[1], sum[1], alg.p)
    Ibz.mul(prod, a[0], b[1])
    Ibz.append(sum[1], sum[1], prod)
    Ibz.mul(prod, a[1], b[0])
    Ibz.append(sum[1], sum[1], prod)
    // ---- j-coord ---------------------------------------------------
    ---------        Ibz.mul(prod, a[0], b[2])
    Ibz.append(sum[2], sum[2], prod)
    Ibz.mul(prod, a[2], b[0])
    Ibz.append(sum[2], sum[2], prod)
    Ibz.mul(prod, a[1], b[3])
    Ibz.sub(sum[2], sum[2], prod)
    Ibz.mul(prod, a[3], b[1])
    Ibz.append(sum[2], sum[2], prod)
    // ---- ij-coord --------------------------------------------------
    ---------        Ibz.mul(prod, a[0], b[3])
    Ibz.append(sum[3], sum[3], prod)
    Ibz.mul(prod, a[3], b[0])
    Ibz.append(sum[3], sum[3], prod)
    Ibz.mul(prod, a[2], b[1])
    Ibz.sub(sum[3], sum[3], prod)
    Ibz.mul(prod, a[1], b[2])
    Ibz.append(sum[3], sum[3], prod)
    IbzVec.copy4(res, sum)
    }

    static public func conj(conj: Elem, x: Elem) {
    Ibz.copy(conj.denom, x.denom)
    Ibz.copy(conj.coord[0], x.coord[0])
    Ibz.neg(conj.coord[1], x.coord[1])
    Ibz.neg(conj.coord[2], x.coord[2])
    Ibz.neg(conj.coord[3], x.coord[3])
    }

    static public func norm(resNum: Ibz, resDenom: Ibz, x: Elem, alg: QuatAlg) {
    let c: Elem = Elem()
    let n: Elem = Elem()
    conj(c, x)
    mul(n, x, c, alg)
    let g: Ibz = Ibz()
    let r: Ibz = Ibz()
    Ibz.gcd(g, n.coord[0], n.denom)
    Ibz.div(resNum, r, n.coord[0], g)
    Ibz.div(resDenom, r, n.denom, g)
    Ibz.abs(resDenom, resDenom)
    Ibz.abs(resNum, resNum)
    }

    static public func normalize(x: Elem) {
    let gcd: Ibz = Ibz()
    let r: Ibz = Ibz()
    IbzVec.content4(gcd, x.coord)
    Ibz.gcd(gcd, gcd, x.denom)
    if (Ibz.isZero(gcd) == 1)        {
            // Degenerate (all-zero coord and zero denom shouldn't occur)
            return;
        }
        Ibz.div(x.denom, r, x.denom, gcd);
        IbzVec.scalarDiv4(x.coord, gcd, x.coord);

        // Ensure positive denominator: if denom < 0, negate both denom and coords.
        if (Ibz.cmp(x.denom, Ibz.ZERO) < 0)
        {
            Ibz.neg(x.denom, x.denom);
            IbzVec.negate4(x.coord, x.coord) {
    }
    }

    static public func makePrimitive(primitiveX: Array<Ibz>, content: Ibz, x: Elem, order: QuatLattice) {
    let ok: Int64 = QuatLattice.contains(primitiveX, order, x)
    if (ok != 1)        {
            throw new IllegalStateException("makePrimitive: element not in order") {
    }
    IbzVec.content4(content, primitiveX)
    let r: Ibz = Ibz()
    for (i in 0..4) {
        Ibz.div(primitiveX[i], r, primitiveX[i], content)
    }
    }

}