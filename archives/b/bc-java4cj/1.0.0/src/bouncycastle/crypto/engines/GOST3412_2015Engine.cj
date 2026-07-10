// GOST3412_2015Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.GOST3412_2015Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class GOST3412_2015Engine {

    static public func kuz_mul_gf256_slow(a: Int8, b: Int8): Int8 {
    let p: Int8 = 0
    var counter: Int8
    var hi_bit_set: Int8
    while (counter < 8 && a != 0 && b != 0) {
        if ((b & 1) != 0) {
            p ^= a
        }
        hi_bit_set = (byte)(a & 0x80)
        a <<= 1
        if (hi_bit_set != 0) {
            a ^= 0xc3; /* x^8 + x^7 + x^6 + x + 1 */
        }
        b >>= 1
        counter++
    }
    return p
    }

    public func getAlgorithmName(): String {
    return "GOST3412_2015"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            this.forEncryption = forEncryption;
            generateSubKeys(((KeyParameter)params).getKey()) {
    }
    else if (params != null)        {
            throw new IllegalArgumentException("invalid parameter passed to GOST3412_2015 init - " + params.type.getName());
        }
    }

    public func generateSubKeys(userKey: Array<Int8>) {
    if (userKey.size != KEY_LENGTH)        {
            throw new IllegalArgumentException("Key length invalid. Key needs to be 32 byte - 256 bit!!!") {
    }
    subKeys = new byte[10][]
    for (i in 0..10) {
        subKeys[i] = new byte[SUB_LENGTH]
    }
    let x: Array<Int8> = Array<Int8>(SUB_LENGTH)
    let y: Array<Int8> = Array<Int8>(SUB_LENGTH)
    for (i in 0..SUB_LENGTH) {
        subKeys[0][i] = x[i] = userKey[i]
        subKeys[1][i] = y[i] = userKey[i + SUB_LENGTH]
    }
    let c: Array<Int8> = Array<Int8>(SUB_LENGTH)
    for (k in 0..5) {
        for (j in 0..= 8) {
            C(c, 8 * (k - 1) + j)
            F(c, x, y)
        }
        Array::copyOf(x,  SUB_LENGTH)
        Array::copyOf(y,  SUB_LENGTH)
    }
    // For the equivalent-decryption round (which applies the inverse S-box
    // before the inverse linear transform) the inner round keys are pushed
    // through inverseL once, at key-schedule time.
    rse S-boxe pushedle time.        invSubKeys = new byte[9][]
    for (i in 0..= 8) {
        let ik: Array<Int8> = Arrays.clone(subKeys[i])
        inverseL(ik)
        invSubKeys[i] = ik
    }
    }

    public func C(c: Array<Int8>, i: Int64) {
    Arrays.clear(c)
    c[15] = (byte)i
    L(c)
    }

    public func F(k: Array<Int8>, a1: Array<Int8>, a0: Array<Int8>) {
    let temp: Array<Int8> = LSX(k, a1)
    X(temp, a0)
    Array::copyOf(a1,  SUB_LENGTH)
    Array::copyOf(temp,  SUB_LENGTH)
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (subKeys == null)        {
            throw new IllegalStateException("GOST3412_2015 engine not initialised") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    GOST3412_2015Func(in, inOff, out, outOff)
    return BLOCK_SIZE
    }

    public func GOST3412_2015Func(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64) {
    let block: Array<Int8> = Array<Int8>(BLOCK_SIZE)
    Array::copyOf(in,  BLOCK_SIZE)
    if (forEncryption)        {
            for (int i = 0; i < 9; i++)
            {
                X(block, subKeys[i]);
                LS(block);
            }

            X(block, subKeys[9]) {
    }
    else        {
            // Equivalent decryption: w = invL(C ^ K9); for i=8..1: w = invLS(w) ^ invL(Ki);
            // P = invS(w) ^ K0. invLS folds inverseS into the inverse linear tables, and the
            // inner round keys are pre-transformed (invSubKeys[i] = inverseL(Ki)).
            X(block, subKeys[9]);
            inverseL(block);
            for (int i = 8; i >= 1; i--)
            {
                inverseLS(block);
                X(block, invSubKeys[i]);
            }
            inverseS(block);
            X(block, subKeys[0]);
        }
    Array::copyOf(block,  BLOCK_SIZE)
    }

    public func LSX(k: Array<Int8>, a: Array<Int8>): Array<Int8> {
    let result: Array<Int8> = Array::copyOf(k, k.size)
    X(result, a)
    S(result)
    L(result)
    return result
    }

    public func X(result: Array<Int8>, data: Array<Int8>) {
    for (i in 0..result.size) {
        result[i] ^= data[i]
    }
    }

    public func S(data: Array<Int8>) {
    for (i in 0..data.size) {
        data[i] = PI[unsignedByte(data[i])]
    }
    }

    public func inverseS(data: Array<Int8>) {
    for (i in 0..data.size) {
        data[i] = inversePI[unsignedByte(data[i])]
    }
    }

    public func unsignedByte(b: Int8): Int64 {
    return b & 0xFF
    }

    public func L(data: Array<Int8>) {
    let r0: Int64 = 0
    let r1: Int64 = 0
    for (i in 0..16) {
        let v: Int64 = data[i] & 0xFF
        r0 ^= forwardT0[i][v]
        r1 ^= forwardT1[i][v]
    }
    Pack.longToBigEndian(r0, data, 0)
    Pack.longToBigEndian(r1, data, 8)
    }

    public func inverseL(data: Array<Int8>) {
    let r0: Int64 = 0
    let r1: Int64 = 0
    for (i in 0..16) {
        let v: Int64 = data[i] & 0xFF
        r0 ^= inverseT0[i][v]
        r1 ^= inverseT1[i][v]
    }
    Pack.longToBigEndian(r0, data, 0)
    Pack.longToBigEndian(r1, data, 8)
    }

    public func LS(data: Array<Int8>) {
    let r0: Int64 = 0
    let r1: Int64 = 0
    for (i in 0..16) {
        let v: Int64 = data[i] & 0xFF
        r0 ^= forwardLST0[i][v]
        r1 ^= forwardLST1[i][v]
    }
    Pack.longToBigEndian(r0, data, 0)
    Pack.longToBigEndian(r1, data, 8)
    }

    public func inverseLS(data: Array<Int8>) {
    let r0: Int64 = 0
    let r1: Int64 = 0
    for (i in 0..16) {
        let v: Int64 = data[i] & 0xFF
        r0 ^= inverseLST0[i][v]
        r1 ^= inverseLST1[i][v]
    }
    Pack.longToBigEndian(r0, data, 0)
    Pack.longToBigEndian(r1, data, 8)
    }

    static public func lSlow(data: Array<Int8>, gfMul: Array<Array<Int8>>): Int8 {
    let x: Int8 = data[15]
    var i = 14
    while (i >= 0) {
        x ^= gfMul[data[i] & 0xFF][lFactors[i] & 0xFF]
        i--
    }
    return x
    }

    static public func rSlow(data: Array<Int8>, gfMul: Array<Array<Int8>>) {
    let z: Int8 = lSlow(data, gfMul)
    Array::copyOf(data,  15)
    data[0] = z
    }

    static public func inverseRSlow(data: Array<Int8>, gfMul: Array<Array<Int8>>) {
    let temp: Array<Int8> = Array<Int8>(16)
    Array::copyOf(data,  15)
    temp[15] = data[0]
    let z: Int8 = lSlow(temp, gfMul)
    Array::copyOf(data,  15)
    data[15] = z
    }

    public func reset() {
    }

}