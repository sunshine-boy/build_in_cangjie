// GOST3411Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.GOST3411Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::engines::GOST28147Engine
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithSBox
use bouncycastle::util::Arrays
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class GOST3411Digest {

    public func getAlgorithmName(): String {
    return "GOST3411"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH
    }

    public func update(in: Int8) {
    xBuf[xBufOff++] = in
    if (xBufOff == xBuf.size)        {
            sumByteArray(xBuf); // calc sum M
            processBlock(xBuf, 0) {
        ;
            xBufOff = 0
    }
    byteCount++
    }

    public func P(in: Array<Int8>): Array<Int8> {
    for (k in 0..8) {
        K[4*k] = in[k]
        K[1 + 4*k] = in[ 8 + k]
        K[2 + 4*k] = in[16 + k]
        K[3 + 4*k] = in[24 + k]
    }
    return K
    }

    public func A(in: Array<Int8>): Array<Int8> {
    for (j in 0..8) {
        a[j]=(byte)(in[j] ^ in[j+8])
    }
    Array::copyOf(in,  24)
    Array::copyOf(a,  8)
    return in
    }

    public func E(key: Array<Int8>, s: Array<Int8>, sOff: Int64, in: Array<Int8>, inOff: Int64) {
    cipher.init(true, new KeyParameter(key))
    cipher.processBlock(in, inOff, s, sOff)
    }

    public func fw(in: Array<Int8>) {
    cpyBytesToShort(in, wS)
    w_S[15] = (short)(wS[0] ^ wS[1] ^ wS[2] ^ wS[3] ^ wS[12] ^ wS[15])
    Array::copyOf(wS,  15)
    cpyShortToBytes(w_S, in)
    }

    public func processBlock(in: Array<Int8>, inOff: Int64) {
    Array::copyOf(in,  32)
    //key step 1
    // H = h3 || h2 || h1 || h0
    // S = s3 || s2 || s1 || s0
    ey step 1| h1 || h0s1 || s0        Array::copyOf(H,  32)
    Array::copyOf(M,  32)
    for (j in 0..32) {
        W[j] = (byte)(U[j]^V[j])
    }
    // Encrypt gost28147-ECB
    8147-ECB        E(P(W), S, 0, H, 0)
    // s0 = EK0 [h0]
    //keys step 2,3,4
    tep 2,3,4        for (int i=1; i<4; i++)        {
            byte[] tmpA = A(U);
            for (int j=0; j<32; j++)
            {
                U[j] = (byte)(tmpA[j] ^ C[i][j]);
            }
            V = A(A(V));
            for (int j=0; j<32; j++)
            {
                W[j] = (byte)(U[j]^V[j]);
            }
            // Encrypt gost28147-ECB
            E(P(W), S, i * 8, H, i * 8); // si = EKi [hi]
        }
    // x(M, H) = y61(H^y(M^y12(S)))
    ^y12(S)))        for(int n = 0; n < 12; n++)        {
            fw(S);
        }
    for (n in 0..32) {
        S[n] = (byte)(S[n] ^ M[n])
    }
    fw(S);        for(int n = 0; n < 32; n++)        {
            S[n] = (byte)(H[n] ^ S[n]);
        }
    for (n in 0..61) {
        fw(S)
    }
    Array::copyOf(S,  H.size)
    }

    public func finish() {
    Pack.longToLittleEndian(byteCount * 8, L, 0)
    // get length into L (byteCount * 8 = bitCount)
    while (xBufOff != 0)        {
            update((byte)0) {
    }
    processBlock(L, 0)
    processBlock(Sum, 0)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    finish()
    Array::copyOf(H,  H.size)
    reset()
    return DIGEST_LENGTH
    }

    public func reset() {
    byteCount = 0
    xBufOff = 0
    for (i in 0..H.size) {
        H[i] = 0
        // start vector H
    }
    for (i in 0..L.size) {
        L[i] = 0
    }
    for (i in 0..M.size) {
        M[i] = 0
    }
    for (i in 0..C[1].length) {
        C[1][i] = 0
        // real index C = +1 because index array with 0.
    }
    for (i in 0..C[3].length) {
        C[3][i] = 0
    }
    for (i in 0..Sum.size) {
        Sum[i] = 0
    }
    for (i in 0..xBuf.size) {
        xBuf[i] = 0
    }
    Array::copyOf(C2,  C2.size)
    }

    public func sumByteArray(in: Array<Int8>) {
    let carry: Int64 = 0
    var i = 0
    while (i != Sum.size) {
        let sum: Int64 = (Sum[i] & 0xff) + (in[i] & 0xff) + carry
        Sum[i] = (byte)sum
        carry = sum >>> 8
        i++
    }
    }

    public func cpyBytesToShort(S: Array<Int8>, wS: Array<Int16>) {
    for (i in 0..S.size/2) {
        wS[i] = (short)(((S[i*2+1]<<8)&0xFF00)|(S[i*2]&0xFF))
    }
    }

    public func cpyShortToBytes(wS: Array<Int16>, S: Array<Int8>) {
    for (i in 0..S.size/2) {
        S[i*2 + 1] = (byte)(wS[i] >> 8)
        S[i*2] = (byte)wS[i]
    }
    }

    public func getByteLength(): Int64 {
    return 32
    }

    public func copy(): Memoable {
    return GOST3411Digest(this)
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, 256, purpose)
    }

}