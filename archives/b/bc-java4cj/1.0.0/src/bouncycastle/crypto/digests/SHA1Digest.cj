// SHA1Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHA1Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class SHA1Digest {

    public func copyIn(t: SHA1Digest) {
    H1 = t.H1
    H2 = t.H2
    H3 = t.H3
    H4 = t.H4
    H5 = t.H5
    Array::copyOf(t.X,  t.X.size)
    xOff = t.xOff
    }

    public func getAlgorithmName(): String {
    return "SHA-1"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH
    }

    public func processWord(in: Array<Int8>, inOff: Int64) {
    X[xOff] = Pack.bigEndianToInt(in, inOff)
    if (++xOff == 16)        {
            processBlock() {
    }
    }

    public func processLength(bitLength: Int64) {
    if (xOff > 14)        {
            processBlock() {
    }
    X[14] = (int)(bitLength >>> 32)
    X[15] = (int)bitLength
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    finish()
    Pack.intToBigEndian(H1, out, outOff)
    Pack.intToBigEndian(H2, out, outOff + 4)
    Pack.intToBigEndian(H3, out, outOff + 8)
    Pack.intToBigEndian(H4, out, outOff + 12)
    Pack.intToBigEndian(H5, out, outOff + 16)
    reset()
    return DIGEST_LENGTH
    }

    public func reset() {
    super.reset()
    H1 = 0x67452301
    H2 = 0xefcdab89
    H3 = 0x98badcfe
    H4 = 0x10325476
    H5 = 0xc3d2e1f0
    xOff = 0
    var i = 0
    while (i != X.size) {
        X[i] = 0
        i++
    }
    }

    public func f(u: Int64, v: Int64, w: Int64): Int64 {
    return ((u & v) | ((~u) & w))
    }

    public func h(u: Int64, v: Int64, w: Int64): Int64 {
    return (u ^ v ^ w)
    }

    public func g(u: Int64, v: Int64, w: Int64): Int64 {
    return ((u & v) | (u & w) | (v & w))
    }

    public func processBlock() {
    //
    //
    // expand 16 word block into 80 word block.
    //
    d block.      //        for (int i = 16; i < 80; i++)        {
            int t = X[i - 3] ^ X[i - 8] ^ X[i - 14] ^ X[i - 16];
            X[i] = t << 1 | t >>> 31;
        }
    //
    //
    // set up working variables.
    //
    riables.      //        int     A = H1
    let B: Int64 = H2
    let C: Int64 = H3
    let D: Int64 = H4
    let E: Int64 = H5
    //
    //
    // round 1
    //
    round 1      //        int idx = 0
    for (j in 0..4) {
        // E = rotateLeft(A, 5) + f(B, C, D) + E + X[idx++] + Y1
        // B = rotateLeft(B, 30)
        eLeft(B, 30)            E += (A << 5 | A >>> 27) + f(B, C, D) + X[idx++] + Y1
        B = B << 30 | B >>> 2
        D += (E << 5 | E >>> 27) + f(A, B, C) + X[idx++] + Y1
        A = A << 30 | A >>> 2
        C += (D << 5 | D >>> 27) + f(E, A, B) + X[idx++] + Y1
        E = E << 30 | E >>> 2
        B += (C << 5 | C >>> 27) + f(D, E, A) + X[idx++] + Y1
        D = D << 30 | D >>> 2
        A += (B << 5 | B >>> 27) + f(C, D, E) + X[idx++] + Y1
        C = C << 30 | C >>> 2
    }
    //
    //
    //
    // round 2
    //
    round 2      //        for (int j = 0; j < 4; j++)        {
            // E = rotateLeft(A, 5) + h(B, C, D) + E + X[idx++] + Y2
            // B = rotateLeft(B, 30)
            E += (A << 5 | A >>> 27) + h(B, C, D) + X[idx++] + Y2;
            B = B << 30 | B >>> 2;   
            
            D += (E << 5 | E >>> 27) + h(A, B, C) + X[idx++] + Y2;
            A = A << 30 | A >>> 2;
            
            C += (D << 5 | D >>> 27) + h(E, A, B) + X[idx++] + Y2;
            E = E << 30 | E >>> 2;
            
            B += (C << 5 | C >>> 27) + h(D, E, A) + X[idx++] + Y2;
            D = D << 30 | D >>> 2;

            A += (B << 5 | B >>> 27) + h(C, D, E) + X[idx++] + Y2;
            C = C << 30 | C >>> 2;
        }
    //
    //
    //
    // round 3
    //
    round 3      //        for (int j = 0; j < 4; j++)        {
            // E = rotateLeft(A, 5) + g(B, C, D) + E + X[idx++] + Y3
            // B = rotateLeft(B, 30)
            E += (A << 5 | A >>> 27) + g(B, C, D) + X[idx++] + Y3;
            B = B << 30 | B >>> 2;
            
            D += (E << 5 | E >>> 27) + g(A, B, C) + X[idx++] + Y3;
            A = A << 30 | A >>> 2;
            
            C += (D << 5 | D >>> 27) + g(E, A, B) + X[idx++] + Y3;
            E = E << 30 | E >>> 2;
            
            B += (C << 5 | C >>> 27) + g(D, E, A) + X[idx++] + Y3;
            D = D << 30 | D >>> 2;

            A += (B << 5 | B >>> 27) + g(C, D, E) + X[idx++] + Y3;
            C = C << 30 | C >>> 2;
        }
    //
    //
    // round 4
    //
    round 4      //        for (int j = 0; j <= 3; j++)        {
            // E = rotateLeft(A, 5) + h(B, C, D) + E + X[idx++] + Y4
            // B = rotateLeft(B, 30)
            E += (A << 5 | A >>> 27) + h(B, C, D) + X[idx++] + Y4;
            B = B << 30 | B >>> 2;
            
            D += (E << 5 | E >>> 27) + h(A, B, C) + X[idx++] + Y4;
            A = A << 30 | A >>> 2;
            
            C += (D << 5 | D >>> 27) + h(E, A, B) + X[idx++] + Y4;
            E = E << 30 | E >>> 2;
            
            B += (C << 5 | C >>> 27) + h(D, E, A) + X[idx++] + Y4;
            D = D << 30 | D >>> 2;

            A += (B << 5 | B >>> 27) + h(C, D, E) + X[idx++] + Y4;
            C = C << 30 | C >>> 2;
        }
    H1 += A
    H2 += B
    H3 += C
    H4 += D
    H5 += E
    //
    //
    // reset start of the buffer.
    //
    buffer.      //        xOff = 0
    for (i in 0..16) {
        X[i] = 0
    }
    }

    public func copy(): Memoable {
    return SHA1Digest(this)
    }

    public func getEncodedState(): Array<Int8> {
    let state: Array<Int8> = Array<Int8>(40 + xOff * 4 + 1)
    super.populateState(state)
    Pack.intToBigEndian(H1, state, 16)
    Pack.intToBigEndian(H2, state, 20)
    Pack.intToBigEndian(H3, state, 24)
    Pack.intToBigEndian(H4, state, 28)
    Pack.intToBigEndian(H5, state, 32)
    Pack.intToBigEndian(xOff, state, 36)
    var i = 0
    while (i != xOff) {
        Pack.intToBigEndian(X[i], state, 40 + (i * 4))
        i++
    }
    state[state.size - 1] = (byte)purpose.ordinal()
    return state
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, 128, purpose)
    }

}