// SM3Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SM3Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class SM3Digest {

    public func copyIn(t: SM3Digest) {
    Array::copyOf(t.V,  this.V.size)
    Array::copyOf(t.inwords,  this.inwords.size)
    xOff = t.xOff
    }

    public func getAlgorithmName(): String {
    return "SM3"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH
    }

    public func copy(): Memoable {
    return SM3Digest(this)
    }

    public func reset(other: Memoable) {
    let d: SM3Digest = (other as SM3Digest)
    super.copyIn(d)
    copyIn(d)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    finish()
    Pack.intToBigEndian(V, out, outOff)
    reset()
    return DIGEST_LENGTH
    }

    public func processWord(in: Array<Int8>, inOff: Int64) {
    inwords[xOff++] = Pack.bigEndianToInt(in, inOff)
    if (this.xOff >= 16)        {
            processBlock() {
    }
    }

    public func processLength(bitLength: Int64) {
    if (this.xOff > (BLOCK_SIZE - 2))        {
            // xOff == 15  --> can't fit the 64 bit length field at tail..
            this.inwords[this.xOff] = 0; // fill with zero
            ++this.xOff;

            processBlock();
        }
        // Fill with zero words, until reach 2nd to last slot
        while (this.xOff < (BLOCK_SIZE - 2))
        {
            this.inwords[this.xOff] = 0;
            ++this.xOff;
        }

        // Store input data length in BITS
        this.inwords[this.xOff++] = (int)(bitLength >>> 32);
        this.inwords[this.xOff++] = (int)(bitLength) {
    }
    }

    public func P0(x: final int): Int64 {
    final int r9 = ((x << 9) | (x >>> (32 - 9)))
    final int r17 = ((x << 17) | (x >>> (32 - 17)))
    return (x ^ r9 ^ r17)
    }

    public func P1(x: final int): Int64 {
    final int r15 = ((x << 15) | (x >>> (32 - 15)))
    final int r23 = ((x << 23) | (x >>> (32 - 23)))
    return (x ^ r15 ^ r23)
    }

    public func FF0(x: final int, y: final int, z: final int): Int64 {
    return (x ^ y ^ z)
    }

    public func FF1(x: final int, y: final int, z: final int): Int64 {
    return ((x & y) | (x & z) | (y & z))
    }

    public func GG0(x: final int, y: final int, z: final int): Int64 {
    return (x ^ y ^ z)
    }

    public func GG1(x: final int, y: final int, z: final int): Int64 {
    return ((x & y) | ((~x) & z))
    }

    public func processBlock() {
    for (j in 0..16) {
        this.W[j] = this.inwords[j]
    }
    for (j in 0..68) {
        let wj3: Int64 = this.W[j - 3]
        let r15: Int64 = ((wj3 << 15) | (wj3 >>> (32 - 15)))
        let wj13: Int64 = this.W[j - 13]
        let r7: Int64 = ((wj13 << 7) | (wj13 >>> (32 - 7)))
        this.W[j] = P1(this.W[j - 16] ^ this.W[j - 9] ^ r15) ^ r7 ^ this.W[j - 6]
    }
    let A: Int64 = this.V[0]
    let B: Int64 = this.V[1]
    let C: Int64 = this.V[2]
    let D: Int64 = this.V[3]
    let E: Int64 = this.V[4]
    let F: Int64 = this.V[5]
    let G: Int64 = this.V[6]
    let H: Int64 = this.V[7]
    for (j in 0..16) {
        let a12: Int64 = ((A << 12) | (A >>> (32 - 12)))
        let s1_: Int64 = a12 + E + T[j]
        let SS1: Int64 = ((s1_ << 7) | (s1_ >>> (32 - 7)))
        let SS2: Int64 = SS1 ^ a12
        let Wj: Int64 = W[j]
        let W1j: Int64 = Wj ^ W[j + 4]
        let TT1: Int64 = FF0(A, B, C) + D + SS2 + W1j
        let TT2: Int64 = GG0(E, F, G) + H + SS1 + Wj
        D = C
        C = ((B << 9) | (B >>> (32 - 9)))
        B = A
        A = TT1
        H = G
        G = ((F << 19) | (F >>> (32 - 19)))
        F = E
        E = P0(TT2)
    }
    // Different FF,GG functions on rounds 16..63
    ds 16..63        for (int j = 16; j < 64; ++j)        {
            int a12 = ((A << 12) | (A >>> (32 - 12)));
            int s1_ = a12 + E + T[j];
            int SS1 = ((s1_ << 7) | (s1_ >>> (32 - 7)));
            int SS2 = SS1 ^ a12;
            int Wj = W[j];
            int W1j = Wj ^ W[j + 4];
            int TT1 = FF1(A, B, C) + D + SS2 + W1j;
            int TT2 = GG1(E, F, G) + H + SS1 + Wj;
            D = C;
            C = ((B << 9) | (B >>> (32 - 9)));
            B = A;
            A = TT1;
            H = G;
            G = ((F << 19) | (F >>> (32 - 19)));
            F = E;
            E = P0(TT2);
        }
    this.V[0] ^= A
    this.V[1] ^= B
    this.V[2] ^= C
    this.V[3] ^= D
    this.V[4] ^= E
    this.V[5] ^= F
    this.V[6] ^= G
    this.V[7] ^= H
    this.xOff = 0
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, 256, purpose)
    }

}