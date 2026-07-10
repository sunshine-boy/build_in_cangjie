// RC564Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RC564Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::RC5Parameters

class RC564Engine {

    public func getAlgorithmName(): String {
    return "RC5-64"
    }

    public func getBlockSize(): Int64 {
    return 2 * bytesPerWord
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof RC5Parameters))        {
            throw new IllegalArgumentException("invalid parameter passed to RC564 init - " + params.type.getName()) {
    }
    let p: RC5Parameters = (params as RC5Parameters)
    this.forEncryption = forEncryption
    _noRounds     = p.getRounds()
    let key: Array<Int8> = p.getKey()
    setKey(key)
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
    //   c = ceil(b/u), where u = wordSize/8 in little-endian order.
    //   In other words, we fill up L using u consecutive key bytes
    //   of K. Any unfilled byte positions in L are zeroed. In the
    //   case that b = c = 0, set c = 1 and L[0] = 0.
    //
    PANSION:      //pansion.      //Phase 1:.c-1] ofn order.ey bytes. In the[0] = 0.      //        long[]   L = new long[(key.size + (bytesPerWord - 1)) / bytesPerWord]
    var i = 0
    while (i != key.size) {
        L[i / bytesPerWord] += (long)(key[i] & 0xff) << (8 * (i % bytesPerWord))
        i++
    }
    //
    //
    // Phase 2:
    //   Initialize S to a particular fixed pseudo-random bit pattern
    //   using an arithmetic progression modulo 2^wordsize determined
    //   by the magic numbers, Pw & Qw.
    //
    Phase 2: patternterminedPw & Qw.      //        _S            = new long[2*(_noRounds + 1)]
    _S[0] = P64
    for (i in 0.._S.size) {
        _S[i] = (_S[i-1] + Q64)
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
    let B: Int64 = bytesToWord(in, inOff + bytesPerWord) + _S[1]
    for (i in 0..= _noRounds) {
        A = rotateLeft(A ^ B, B) + _S[2*i]
        B = rotateLeft(B ^ A, A) + _S[2*i+1]
    }
    wordToBytes(A, out, outOff)
    wordToBytes(B, out, outOff + bytesPerWord)
    return 2 * bytesPerWord
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let A: Int64 = bytesToWord(in, inOff)
    let B: Int64 = bytesToWord(in, inOff + bytesPerWord)
    var i = _noRounds
    while (i >= 1) {
        B = rotateRight(B - _S[2*i+1], A) ^ A
        A = rotateRight(A - _S[2*i],   B) ^ B
        i--
    }
    wordToBytes(A - _S[0], out, outOff)
    wordToBytes(B - _S[1], out, outOff + bytesPerWord)
    return 2 * bytesPerWord
    }

    public func rotateLeft(x: Int64, y: Int64): Int64 {
    return ((x << (y & (wordSize-1))) | (x >>> (wordSize - (y & (wordSize-1)))))
    }

    public func rotateRight(x: Int64, y: Int64): Int64 {
    return ((x >>> (y & (wordSize-1))) | (x << (wordSize - (y & (wordSize-1)))))
    }

    public func bytesToWord(src: Array<Int8>, srcOff: Int64): Int64 {
    let word: Int64 = 0
    var i = bytesPerWord - 1
    while (i >= 0) {
        word = (word << 8) + (src[i + srcOff] & 0xff)
        i--
    }
    return word
    }

    public func wordToBytes(word: Int64, dst: Array<Int8>, dstOff: Int64) {
    for (i in 0..bytesPerWord) {
        dst[i + dstOff] = (byte)word
        word >>>= 8
    }
    }

}