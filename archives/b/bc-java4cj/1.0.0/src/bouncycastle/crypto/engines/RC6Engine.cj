// RC6Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RC6Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::*
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class RC6Engine {

    public func getAlgorithmName(): String {
    return "RC6"
    }

    public func getBlockSize(): Int64 {
    return 4 * bytesPerWord
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("invalid parameter passed to RC6 init - " + params.type.getName()) {
    }
    let p: KeyParameter = (params as KeyParameter)
    this.forEncryption = forEncryption
    let key: Array<Int8> = p.getKey()
    setKey(key)
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), key.size * 8, params, Utils.getPurpose(forEncryption)))
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let blockSize: Int64 = getBlockSize()
    if (_S == null)        {
            throw new IllegalStateException("RC6 engine not initialised") {
    }
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + blockSize) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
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
    // compute number of dwords
    PANSION:      //pansion.      //Phase 1:.c-1] ofn order.ey bytes. In the[0] = 0.      //f dwords        int c = (key.size + (bytesPerWord - 1)) / bytesPerWord
    if (c == 0) {
        c = 1
    }
    let L: Array<Int64> = Array<Int64>((key.size + bytesPerWord - 1) / bytesPerWord)
    // load all key bytes into array of key dwords
    ey dwords        for (int i = key.size - 1; i >= 0; i--)        {
            L[i / bytesPerWord] = (L[i / bytesPerWord] << 8) + (key[i] & 0xff);
        }
    //
    //
    // Phase 2:
    //   Key schedule is placed in a array of 2+2*ROUNDS+2 = 44 dwords.
    //   Initialize S to a particular fixed pseudo-random bit pattern
    //   using an arithmetic progression modulo 2^wordsize determined
    //   by the magic numbers, Pw & Qw.
    //
    Phase 2: dwords. patternterminedPw & Qw.      //        _S            = new int[2+2*_noRounds+2]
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
    let A: Int64 = 0
    let B: Int64 = 0
    let i: Int64 = 0, j = 0
    for (k in 0..iter) {
        A = _S[i] = rotateLeft(_S[i] + A + B, 3)
        B =  L[j] = rotateLeft(L[j] + A + B, A+B)
        i = (i+1) % _S.size
        j = (j+1) %  L.size
    }
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    // load A,B,C and D registers from in.
    from in.        int A = bytesToWord(in, inOff)
    let B: Int64 = bytesToWord(in, inOff + bytesPerWord)
    let C: Int64 = bytesToWord(in, inOff + bytesPerWord*2)
    let D: Int64 = bytesToWord(in, inOff + bytesPerWord*3)
    // Do pseudo-round #0: pre-whitening of B and D
    tening of B and D        B += _S[0]
    D += _S[1]
    // perform round #1,#2 ... #ROUNDS of encryption
    cryption         for (int i = 1; i <= _noRounds; i++)        {
            int t = 0,u = 0;
            
            t = B*(2*B+1);
            t = rotateLeft(t,5);
            
            u = D*(2*D+1);
            u = rotateLeft(u,5);
            
            A ^= t;
            A = rotateLeft(A,u);
            A += _S[2*i];
            
            C ^= u;
            C = rotateLeft(C,t);
            C += _S[2*i+1];
            
            int temp = A;
            A = B;
            B = C;
            C = D;
            D = temp;            
        }
    // do pseudo-round #(ROUNDS+1) : post-whitening of A and C
    A and C        A += _S[2*_noRounds+2]
    C += _S[2*_noRounds+3]
    // store A, B, C and D registers to out
    isters to out                wordToBytes(A, out, outOff)
    wordToBytes(B, out, outOff + bytesPerWord)
    wordToBytes(C, out, outOff + bytesPerWord*2)
    wordToBytes(D, out, outOff + bytesPerWord*3)
    return 4 * bytesPerWord
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    // load A,B,C and D registers from out.
    rom out.        int A = bytesToWord(in, inOff)
    let B: Int64 = bytesToWord(in, inOff + bytesPerWord)
    let C: Int64 = bytesToWord(in, inOff + bytesPerWord*2)
    let D: Int64 = bytesToWord(in, inOff + bytesPerWord*3)
    // Undo pseudo-round #(ROUNDS+1) : post whitening of A and C
    A and C         C -= _S[2*_noRounds+3]
    A -= _S[2*_noRounds+2]
    // Undo round #ROUNDS, .., #2,#1 of encryption
    #1 of encryption         for (int i = _noRounds; i >= 1; i--)        {
            int t=0,u = 0;
            
            int temp = D;
            D = C;
            C = B;
            B = A;
            A = temp;
            
            t = B*(2*B+1);
            t = rotateLeft(t, LGW);
            
            u = D*(2*D+1);
            u = rotateLeft(u, LGW);
            
            C -= _S[2*i+1];
            C = rotateRight(C,t);
            C ^= u;
            
            A -= _S[2*i];
            A = rotateRight(A,u);
            A ^= t;
            
        }
    // Undo pseudo-round #0: pre-whitening of B and D
    B and D        D -= _S[1]
    B -= _S[0]
    wordToBytes(A, out, outOff)
    wordToBytes(B, out, outOff + bytesPerWord)
    wordToBytes(C, out, outOff + bytesPerWord*2)
    wordToBytes(D, out, outOff + bytesPerWord*3)
    return 4 * bytesPerWord
    }

    public func rotateLeft(x: Int64, y: Int64): Int64 {
    return (x << y) | (x >>> -y)
    }

    public func rotateRight(x: Int64, y: Int64): Int64 {
    return (x >>> y) | (x << -y)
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