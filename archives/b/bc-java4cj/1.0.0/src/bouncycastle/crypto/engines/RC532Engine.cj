// RC532Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RC532Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::RC5Parameters

class RC532Engine {

    public func getAlgorithmName(): String {
    return "RC5-32"
    }

    public func getBlockSize(): Int64 {
    return 2 * 4
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    var key: Array<Int8>
    if (params instanceof RC5Parameters)        {
            RC5Parameters       p = (RC5Parameters)params;

            _noRounds     = p.getRounds();

            key = p.getKey();
            setKey(key) {
    }
    else if (params instanceof KeyParameter)        {
            KeyParameter       p = (KeyParameter)params;

            key = p.getKey();
            setKey(key);
        }
    else        {
            throw new IllegalArgumentException("invalid parameter passed to RC532 init - " + params.type.getName());
        }
    this.forEncryption = forEncryption
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), key.size * 8, params, Utils.getPurpose(forEncryption)))
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    return (if((forEncryption)) { encryptBlock(in, inOff, out, outOff) } else { decryptBlock(in, inOff, out, outOff) })
    }

    public func reset() {
    }

    public func setKey(key: Array<Int8>) {
    //
    //
    // KEY EXPANSION:
    //
    // There are 3 phases to the key expansion.
    //
    // Phase 1:
    //   Copy the secret key K[0...b-1] into an array L[0..c-1] of
    //   c = ceil(b/u), where u = 32/8 in little-endian order.
    //   In other words, we fill up L using u consecutive key bytes
    //   of K. Any unfilled byte positions in L are zeroed. In the
    //   case that b = c = 0, set c = 1 and L[0] = 0.
    //
    PANSION:      //pansion.      //Phase 1:.c-1] ofn order.ey bytes. In the[0] = 0.      //        int[]   L = new int[(key.size + (4 - 1)) / 4]
    var i = 0
    while (i != key.size) {
        L[i / 4] += (key[i] & 0xff) << (8 * (i % 4))
        i++
    }
    //
    //
    // Phase 2:
    //   Initialize S to a particular fixed pseudo-random bit pattern
    //   using an arithmetic progression modulo 2^wordsize determined
    //   by the magic numbers, Pw & Qw.
    //
    Phase 2: patternterminedPw & Qw.      //        _S            = new int[2*(_noRounds + 1)]
    _S[0] = P32
    for (i in 0.._S.size) {
        _S[i] = (_S[i-1] + Q32)
    }
    //
    //
    // Phase 3:
    //   Mix in the user's secret key in 3 passes over the arrays S & L.
    //   The max of the arrays sizes is used as the loop control
    //
    Phase 3:s S & L. control      //        int iter
    if (L.size > _S.size) {
        iter = 3 * L.size
    }
    else        {
            iter = 3 * _S.size;
        }
    let A: Int64 = 0, B = 0
    let i: Int64 = 0, j = 0
    for (k in 0..iter) {
        A = _S[i] = rotateLeft(_S[i] + A + B, 3)
        B =  L[j] = rotateLeft(L[j] + A + B, A+B)
        i = (i+1) % _S.size
        j = (j+1) %  L.size
    }
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let A: Int64 = bytesToWord(in, inOff) + _S[0]
    let B: Int64 = bytesToWord(in, inOff + 4) + _S[1]
    for (i in 0..= _noRounds) {
        A = rotateLeft(A ^ B, B) + _S[2*i]
        B = rotateLeft(B ^ A, A) + _S[2*i+1]
    }
    wordToBytes(A, out, outOff)
    wordToBytes(B, out, outOff + 4)
    return 2 * 4
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let A: Int64 = bytesToWord(in, inOff)
    let B: Int64 = bytesToWord(in, inOff + 4)
    var i = _noRounds
    while (i >= 1) {
        B = rotateRight(B - _S[2*i+1], A) ^ A
        A = rotateRight(A - _S[2*i],   B) ^ B
        i--
    }
    wordToBytes(A - _S[0], out, outOff)
    wordToBytes(B - _S[1], out, outOff + 4)
    return 2 * 4
    }

    public func rotateLeft(x: Int64, y: Int64): Int64 {
    return ((x << (y & (32-1))) | (x >>> (32 - (y & (32-1)))))
    }

    public func rotateRight(x: Int64, y: Int64): Int64 {
    return ((x >>> (y & (32-1))) | (x << (32 - (y & (32-1)))))
    }

    public func bytesToWord(src: Array<Int8>, srcOff: Int64): Int64 {
    return (src[srcOff] & 0xff) | ((src[srcOff + 1] & 0xff) << 8)            | ((src[srcOff + 2] & 0xff) << 16) | ((src[srcOff + 3] & 0xff) << 24)
    }

    public func wordToBytes(word: Int64, dst: Array<Int8>, dstOff: Int64) {
    dst[dstOff] = (byte)word
    dst[dstOff + 1] = (byte)(word >> 8)
    dst[dstOff + 2] = (byte)(word >> 16)
    dst[dstOff + 3] = (byte)(word >> 24)
    }

}