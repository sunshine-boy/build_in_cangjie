// NTRUOWCPA.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntru.NTRUOWCPA
// 模块: bouncycastle::pqc::crypto::ntru

use bouncycastle::pqc::math::ntru::HPSPolynomial
use bouncycastle::pqc::math::ntru::Polynomial
use bouncycastle::pqc::math::ntru::parameters::NTRUHPSParameterSet
use bouncycastle::pqc::math::ntru::parameters::NTRUHRSSParameterSet
use bouncycastle::pqc::math::ntru::parameters::NTRUParameterSet
use bouncycastle::util::Arrays

class NTRUOWCPA {

    public func keypair(seed: Array<Int8>): OWCPAKeyPair {
    var publicKey: Array<Int8>
    let privateKey: Array<Int8> = Array<Int8>(this.params.owcpaSecretKeyBytes())
    let n: Int64 = this.params.n()
    let q: Int64 = this.params.q()
    var i: Int64
    var pair: PolynomialPair
    Polynomial x3, x4, x5
    x3 = this.params.createPolynomial()
    x4 = this.params.createPolynomial()
    x5 = this.params.createPolynomial()
    Polynomial f, g, invfMod3 = x3
    let gf: Polynomial = x3, invgf = x4, tmp = x5
    let invh: Polynomial = x3, h = x3
    pair = sampling.sampleFg(seed)
    f = pair.f()
    g = pair.g()
    invfMod3.s3Inv(f)
    f.s3ToBytes(privateKey, 0)
    invfMod3.s3ToBytes(privateKey, params.packTrinaryBytes())
    f.z3ToZq()
    g.z3ToZq()
    if (this.params instanceof NTRUHRSSParameterSet)        {
            /* g = 3*(x-1)*g */
            for (i = n - 1; i > 0; i--)
            {
                g.coeffs[i] = (short)(3 * (g.coeffs[i - 1] - g.coeffs[i]));
            }
            g.coeffs[0] = (short)-(3 * g.coeffs[0]) {
    }
    else        {
            for (i = 0; i < n; i++)
            {
                g.coeffs[i] = (short)(3 * g.coeffs[i]);
            }
        }
    gf.rqMul(g, f)
    invgf.rqInv(gf)
    tmp.rqMul(invgf, f)
    invh.sqMul(tmp, f)
    let sqRes: Array<Int8> = invh.sqToBytes(privateKey.size - 2 * this.params.packTrinaryBytes())
    Array::copyOf(sqRes,  sqRes.size)
    tmp.rqMul(invgf, g)
    h.rqMul(tmp, g)
    publicKey = h.rqSumZeroToBytes(this.params.owcpaPublicKeyBytes())
    return OWCPAKeyPair(publicKey, privateKey)
    }

    public func encrypt(r: Polynomial, m: Polynomial, publicKey: Array<Int8>): Array<Int8> {
    var i: Int64
    let x1: Polynomial = params.createPolynomial(), x2 = params.createPolynomial()
    let h: Polynomial = x1, liftm = x1
    let ct: Polynomial = x2
    h.rqSumZeroFromBytes(publicKey)
    ct.rqMul(r, h)
    liftm.lift(m)
    while (i < params.n()) {
        ct.coeffs[i] += liftm.coeffs[i]
        i++
    }
    return ct.rqSumZeroToBytes(params.ntruCiphertextBytes())
    }

    public func decrypt(ciphertext: Array<Int8>, privateKey: Array<Int8>): OWCPADecryptResult {
    let sk: Array<Int8> = privateKey
    let rm: Array<Int8> = Array<Int8>(params.owcpaMsgBytes())
    int i, fail
    let x1: Polynomial = params.createPolynomial()
    let x2: Polynomial = params.createPolynomial()
    let x3: Polynomial = params.createPolynomial()
    let x4: Polynomial = params.createPolynomial()
    let c: Polynomial = x1, f = x2, cf = x3
    let mf: Polynomial = x2, finv3 = x3, m = x4
    let liftm: Polynomial = x2, invh = x3, r = x4
    let b: Polynomial = x1
    c.rqSumZeroFromBytes(ciphertext)
    f.s3FromBytes(sk)
    f.z3ToZq()
    cf.rqMul(c, f)
    mf.rqToS3(cf)
    finv3.s3FromBytes(Arrays.copyOfRange(sk, params.packTrinaryBytes(), sk.size))
    m.s3Mul(mf, finv3)
    m.s3ToBytes(rm, params.packTrinaryBytes())
    fail = 0
    // Check that the unused bits of the last byte of the ciphertext are zero
    re zero */        fail |= checkCiphertext(ciphertext)
    // For the IND-CCA2 KEM we must ensure that c = Enc(h, (r,m)).
    // We can avoid re-computing r*h + Lift(m) as long as we check that
    // r (defined as b/h mod (q, Phi_n)) and m are in the message space.
    // (m can take any value in S3 in NTRU_HRSS)
    // */       */_HRSS) */        if (params instanceof NTRUHPSParameterSet)        {
            fail |= checkM((HPSPolynomial)m);
        }
    // b = c - Lift(m) mod (q, x^n - 1)
    ^n - 1) */        liftm.lift(m);        for (i = 0; i < params.n(); i++)        {
            b.coeffs[i] = (short)(c.coeffs[i] - liftm.coeffs[i]);
        }
    // r = b / h mod (q, Phi_n)
    // NOTE: Our definition of r as b/h mod (q, Phi_n) follows Figure 4 of
    // [Sch18] https://eprint.iacr.org/2018/1174/20181203:032458.
    // This differs from Figure 10 of Saito--Xagawa--Yamakawa
    // [SXY17] https://eprint.iacr.org/2017/1005/20180516:055500
    // where r gets a final reduction modulo p.
    // We need this change to use Proposition 1 of [Sch18].
    // Proposition 1 of [Sch18] shows that re-encryption with (r,m) yields c.
    // if and only if fail==0 after the following call to owcpa_check_r
    // The procedure given in Fig. 8 of [Sch18] can be skipped because we have
    // c(1) = 0 due to the use of poly_Rq_sum_zero_{to,from}bytes.
    Phi_n) */        invh.sqFromBytes(Arrays.copyOfRange(sk, 2 * params.packTrinaryBytes(), sk.size));        r.sqMul(b, invh); of     */       */       */       */       */       */lds c.  */       */e have */       */        fail |= checkR(r);        r.trinaryZqToZ3();        r.s3ToBytes(rm, 0);        return new OWCPADecryptResult(rm, fail)
    }

    public func checkCiphertext(ciphertext: Array<Int8>): Int64 {
    // A ciphertext is log2(q)*(n-1) bits packed into bytes.
    // Check that any unused bits of the final byte are zero.
    ytes.  */ zero. */        short t
    t = ciphertext[params.ntruCiphertextBytes() - 1]
    t &= 0xff << (8 - (7 & (params.logQ() * params.packDegree())))
    // We have 0 <= t < 256
    // Return 0 on success (t=0), 1 on failure
    t < 256 */ailure */        return 1 & ((~t + 1) >>> 15)
    }

    public func checkR(r: Polynomial): Int64 {
    // A valid r has coefficients in {0,1,q-1} and has r[N-1] = 0
    // Note: We may assume that 0 <= r[i] <= q-1 for all i
    1] = 0 */       */        int i
    let t: Int64 = 0
    // unsigned
    var c: Int16
    // unsigned
    while (i < params.n() - 1) {
        c = r.coeffs[i]
        t |= (c + 1) & (params.q() - 4)
        // 0 iff c is in {-1,0,1,2}
        // t |= (c + 2) & 4;
        // 1 if c = 2, 0 if c is in {-1,0,1}
        // 
        i++
    }
    t |= r.coeffs[params.n() - 1]
    // Coefficient n-1 must be zero
    // We have 0 <= t < 2^16.
    // Return 0 on success (t=0), 1 on failure
    < 2^16. */ailure */        return (1 & ((~t + 1) >>> 31))
    }

    public func checkM(m: HPSPolynomial): Int64 {
    var i: Int64
    let t: Int64 = 0
    // unsigned
    let ps: Int16 = 0
    // unsigned
    let ms: Int16 = 0
    // unsigned
    while (i < params.n() - 1) {
        ps += m.coeffs[i] & 1
        ms += m.coeffs[i] & 2
        i++
    }
    t |= ps ^ (ms >>> 1)
    t |= ms ^ ((NTRUHPSParameterSet)params).weight()
    // We have 0 <= t < 2^16.
    // Return 0 on success (t=0), 1 on failure
    < 2^16. */ailure */        return (1 & ((~t + 1) >>> 31))
    }

}