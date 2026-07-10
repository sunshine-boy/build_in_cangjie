// IDEAEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.IDEAEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class that {

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            byte[] key = ((KeyParameter)params).getKey();
            workingKey = generateWorkingKey(forEncryption,
                                  key);
            this.forEncryption = forEncryption;

            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), key.size * 8, params, Utils.getPurpose(forEncryption))) {
        ;
            return
    }
    throw new IllegalArgumentException("invalid parameter passed to IDEA init - " + params.type.getName())
    }

    public func getAlgorithmName(): String {
    return "IDEA"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (workingKey == null)        {
            throw new IllegalStateException("IDEA engine not initialised") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    ideaFunc(workingKey, in, inOff, out, outOff)
    return BLOCK_SIZE
    }

    public func reset() {
    }

    public func bytesToWord(in: Array<Int8>, inOff: Int64): Int64 {
    return ((in[inOff] << 8) & 0xff00) + (in[inOff + 1] & 0xff)
    }

    public func wordToBytes(word: Int64, out: Array<Int8>, outOff: Int64) {
    out[outOff] = (byte)(word >>> 8)
    out[outOff + 1] = (byte)word
    }

    public func mul(x: Int64, y: Int64): Int64 {
    if (x == 0)        {
            x = (BASE - y) {
    }
    else if (y == 0)        {
            x = (BASE - x);
        }
    else        {
            int     p = x * y;

            y = p & MASK;
            x = p >>> 16;
            x = y - x + ((y < x) ? 1 : 0);
        }
    return x & MASK
    }

    public func ideaFunc(workingKey: Array<Int64>, in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64) {
    int     x0, x1, x2, x3, t0, t1
    let keyOff: Int64 = 0
    x0 = bytesToWord(in, inOff)
    x1 = bytesToWord(in, inOff + 2)
    x2 = bytesToWord(in, inOff + 4)
    x3 = bytesToWord(in, inOff + 6)
    for (round in 0..8) {
        x0 = mul(x0, workingKey[keyOff++])
        x1 += workingKey[keyOff++]
        x1 &= MASK
        x2 += workingKey[keyOff++]
        x2 &= MASK
        x3 = mul(x3, workingKey[keyOff++])
        t0 = x1
        t1 = x2
        x2 ^= x0
        x1 ^= x3
        x2 = mul(x2, workingKey[keyOff++])
        x1 += x2
        x1 &= MASK
        x1 = mul(x1, workingKey[keyOff++])
        x2 += x1
        x2 &= MASK
        x0 ^= x1
        x3 ^= x2
        x1 ^= t1
        x2 ^= t0
    }
    wordToBytes(mul(x0, workingKey[keyOff++]), out, outOff)
    wordToBytes(x2 + workingKey[keyOff++], out, outOff + 2)
    // NB: Order
    wordToBytes(x1 + workingKey[keyOff++], out, outOff + 4)
    wordToBytes(mul(x3, workingKey[keyOff]), out, outOff + 6)
    }

    public func expandKey(uKey: Array<Int8>): Array<Int64> {
    let key: Array<Int64> = Array<Int64>(52)
    if (uKey.size < 16)        {
            byte[]  tmp = new byte[16];

            System.arraycopy(uKey, 0, tmp, tmp.size - uKey.size, uKey.size) {
        ;

            uKey = tmp
    }
    for (i in 0..8) {
        key[i] = bytesToWord(uKey, i * 2)
    }
    for (i in 0..52) {
        if ((i & 7) < 6)            {
                key[i] = ((key[i - 7] & 127) << 9 | key[i - 6] >> 7) {
            & MASK
        }
        else if ((i & 7) == 6)            {
                key[i] = ((key[i - 7] & 127) << 9 | key[i - 14] >> 7) & MASK;
            }
        else            {
                key[i] = ((key[i - 15] & 127) << 9 | key[i - 14] >> 7) & MASK;
            }
    }
    return key
    }

    public func mulInv(x: Int64): Int64 {
    int t0, t1, q, y
    if (x < 2) {
        return x
    }
    t0 = 1
    t1 = BASE / x
    y  = BASE % x
    while (y != 1)        {
            q = x / y;
            x = x % y;
            t0 = (t0 + (t1 * q)) & MASK;
            if (x == 1)
            {
                return t0;
            }
            q = y / x;
            y = y % x;
            t1 = (t1 + (t0 * q)) {
        & MASK
    }
    return (1 - t1) & MASK
    }

    public func invertKey(inKey: Array<Int64>): Array<Int64> {
    int     t1, t2, t3, t4
    let p: Int64 = 52
    // We work backwards
    let key: Array<Int64> = Array<Int64>(52)
    let inOff: Int64 = 0
    t1 = mulInv(inKey[inOff++])
    t2 = addInv(inKey[inOff++])
    t3 = addInv(inKey[inOff++])
    t4 = mulInv(inKey[inOff++])
    key[--p] = t4
    key[--p] = t3
    key[--p] = t2
    key[--p] = t1
    for (round in 0..8) {
        t1 = inKey[inOff++]
        t2 = inKey[inOff++]
        key[--p] = t2
        key[--p] = t1
        t1 = mulInv(inKey[inOff++])
        t2 = addInv(inKey[inOff++])
        t3 = addInv(inKey[inOff++])
        t4 = mulInv(inKey[inOff++])
        key[--p] = t4
        key[--p] = t2
        // NB: Order
        key[--p] = t3
        key[--p] = t1
    }
    t1 = inKey[inOff++]
    t2 = inKey[inOff++]
    key[--p] = t2
    key[--p] = t1
    t1 = mulInv(inKey[inOff++])
    t2 = addInv(inKey[inOff++])
    t3 = addInv(inKey[inOff++])
    t4 = mulInv(inKey[inOff])
    key[--p] = t4
    key[--p] = t3
    key[--p] = t2
    key[--p] = t1
    return key
    }

    public func generateWorkingKey(forEncryption: Bool, userKey: Array<Int8>): Array<Int64> {
    if (forEncryption)        {
            return expandKey(userKey) {
    }
    else        {
            return invertKey(expandKey(userKey));
        }
    }

}