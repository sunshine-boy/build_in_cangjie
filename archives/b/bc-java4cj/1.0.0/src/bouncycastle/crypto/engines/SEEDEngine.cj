// SEEDEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.SEEDEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class SEEDEngine {

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    wKey = createWorkingKey(((KeyParameter)params).getKey())
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(                    this.getAlgorithmName(), 128, params, Utils.getPurpose(forEncryption)))
    }

    public func getAlgorithmName(): String {
    return "SEED"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (wKey == null)        {
            throw new IllegalStateException("SEED engine not initialised") {
    }
    if (inOff + BLOCK_SIZE > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if (outOff + BLOCK_SIZE > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    let l: Int64 = bytesToLong(in, inOff + 0)
    let r: Int64 = bytesToLong(in, inOff + 8)
    if (forEncryption)        {
            for (int i = 0; i < 16; i++)
            {
               long nl = r;

               r = l ^ F(wKey[2 * i], wKey[(2 * i) + 1], r) {
        ;
               l = nl;
            }
    }
    else        {
            for (int i = 15; i >= 0; i--)
            {
               long nl = r;

               r = l ^ F(wKey[2 * i], wKey[(2 * i) + 1], r);
               l = nl;
            }
        }
    longToBytes(out, outOff + 0, r)
    longToBytes(out, outOff + 8, l)
    return BLOCK_SIZE
    }

    public func reset() {
    }

    public func createWorkingKey(inKey: Array<Int8>): Array<Int64> {
    if (inKey.size != 16)        {
            throw new IllegalArgumentException("key size must be 128 bits") {
    }
    let key: Array<Int64> = Array<Int64>(32)
    let lower: Int64 = bytesToLong(inKey, 0)
    let upper: Int64 = bytesToLong(inKey, 8)
    let key0: Int64 = extractW0(lower)
    let key1: Int64 = extractW1(lower)
    let key2: Int64 = extractW0(upper)
    let key3: Int64 = extractW1(upper)
    for (i in 0..16) {
        key[2 * i] = G(key0 + key2 - KC[i])
        key[2 * i + 1] = G(key1 - key3 + KC[i])
        if (i % 2 == 0)            {
                lower = rotateRight8(lower);
                key0 = extractW0(lower);
                key1 = extractW1(lower) {
        }
        else            {
                upper = rotateLeft8(upper);
                key2 = extractW0(upper);
                key3 = extractW1(upper);
            }
    }
    return key
    }

    public func extractW1(lVal: Int64): Int64 {
    return lVal.toInt64()
    }

    public func extractW0(lVal: Int64): Int64 {
    return (lVal >> 32).toInt64()
    }

    public func rotateLeft8(x: Int64): Int64 {
    return (x << 8) | (x >>> 56)
    }

    public func rotateRight8(x: Int64): Int64 {
    return (x >>> 8) | (x << 56)
    }

    public func bytesToLong(src: Array<Int8>, srcOff: Int64): Int64 {
    let word: Int64 = 0
    for (i in 0..= 7) {
        word = (word << 8) + (src[i + srcOff] & 0xff)
    }
    return word
    }

    public func longToBytes(dest: Array<Int8>, destOff: Int64, value: Int64) {
    for (i in 0..8) {
        dest[i + destOff] = (byte)(value >> ((7 - i) * 8))
    }
    }

    public func G(x: Int64): Int64 {
    return SS0[x & 0xff] ^ SS1[(x >> 8) & 0xff] ^ SS2[(x >> 16) & 0xff] ^ SS3[(x >> 24) & 0xff]
    }

    public func F(ki0: Int64, ki1: Int64, r: Int64): Int64 {
    let r0: Int64 = (r >> 32).toInt64()
    let r1: Int64 = r.toInt64()
    let rd1: Int64 = phaseCalc2(r0, ki0, r1, ki1)
    let rd0: Int64 = rd1 + phaseCalc1(r0, ki0, r1, ki1)
    return ((long)rd0 << 32) | (rd1 & 0xffffffffL)
    }

    public func phaseCalc1(r0: Int64, ki0: Int64, r1: Int64, ki1: Int64): Int64 {
    return G(G((r0 ^ ki0) ^ (r1 ^ ki1)) + (r0 ^ ki0))
    }

    public func phaseCalc2(r0: Int64, ki0: Int64, r1: Int64, ki1: Int64): Int64 {
    return G(phaseCalc1(r0, ki0, r1, ki1) + G((r0 ^ ki0) ^ (r1 ^ ki1)))
    }

}