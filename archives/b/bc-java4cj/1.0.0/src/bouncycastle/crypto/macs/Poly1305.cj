// Poly1305.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.Poly1305
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::generators::Poly1305KeyGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Pack

class Poly1305 {

    public func init(params: CipherParameters) {
    var nonce: Array<Int8>? = null
    if (cipher != null)        {
            if (!(params instanceof ParametersWithIV))
            {
                throw new IllegalArgumentException("Poly1305 requires an IV when used with a block cipher.");
            }
            
            ParametersWithIV ivParams = (ParametersWithIV)params;
            nonce = ivParams.getIV();
            params = ivParams.getParameters() {
    }
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("Poly1305 requires a key.") {
    }
    let keyParams: KeyParameter = (params as KeyParameter)
    setKey(keyParams.getKey(), nonce)
    reset()
    }

    public func setKey(key: Array<final byte>, nonce: Array<final byte>) {
    if (key.size != 32)        {
            throw new IllegalArgumentException("Poly1305 key must be 256 bits.") {
    }
    if (cipher != null && (nonce == null || nonce.size != BLOCK_SIZE))        {
            throw new IllegalArgumentException("Poly1305 requires a 128 bit IV.") {
    }
    // Extract r portion of key (and "clamp" the values)
    // NOTE: The masks perform the key "clamping" implicitly
    // Precompute multipliers
    e values)        int t0 = Pack.littleEndianToInt(key, 0);        int t1 = Pack.littleEndianToInt(key, 4);        int t2 = Pack.littleEndianToInt(key, 8);        int t3 = Pack.littleEndianToInt(key, 12);mplicitly        r0 =   t0                       & 0x03FFFFFF;        r1 = ((t0 >>> 26) | (t1 <<  6)) & 0x03FFFF03;        r2 = ((t1 >>> 20) | (t2 << 12)) & 0x03FFC0FF;        r3 = ((t2 >>> 14) | (t3 << 18)) & 0x03F03FFF;        r4 =  (t3 >>>  8)               & 0x000FFFFF;ltipliers        s1 = r1 * 5;        s2 = r2 * 5;        s3 = r3 * 5;        s4 = r4 * 5;        final byte[] kBytes;        final int kOff;        if (cipher == null)        {
            kBytes = key;
            kOff = BLOCK_SIZE;
        }
    else        {
            // Compute encrypted nonce
            kBytes = new byte[BLOCK_SIZE];
            kOff = 0;

            cipher.init(true, new KeyParameter(key, BLOCK_SIZE, BLOCK_SIZE));
            cipher.processBlock(nonce, 0, kBytes, 0);
        }
    k0 = Pack.littleEndianToInt(kBytes, kOff + 0);        k1 = Pack.littleEndianToInt(kBytes, kOff + 4);        k2 = Pack.littleEndianToInt(kBytes, kOff + 8);        k3 = Pack.littleEndianToInt(kBytes, kOff + 12)
    }

    public func getAlgorithmName(): String {
    return (if(cipher == null) { "Poly1305" } else { "Poly1305-" + cipher.getAlgorithmName() })
    }

    public func getMacSize(): Int64 {
    return BLOCK_SIZE
    }

    public func update(in: final byte) {
    singleByte[0] = in
    update(singleByte, 0, 1)
    }

    public func processBlock() {
    if (currentBlockOffset < BLOCK_SIZE)        {
            currentBlock[currentBlockOffset] = 1;
            for (int i = currentBlockOffset + 1; i < BLOCK_SIZE; i++) {
        currentBlock[i] = 0;
            }
    }
    final long t0 = 0xffffffffL & Pack.littleEndianToInt(currentBlock, 0)
    final long t1 = 0xffffffffL & Pack.littleEndianToInt(currentBlock, 4)
    final long t2 = 0xffffffffL & Pack.littleEndianToInt(currentBlock, 8)
    final long t3 = 0xffffffffL & Pack.littleEndianToInt(currentBlock, 12)
    h0 += t0 & 0x3ffffff
    h1 += (((t1 << 32) | t0) >>> 26) & 0x3ffffff
    h2 += (((t2 << 32) | t1) >>> 20) & 0x3ffffff
    h3 += (((t3 << 32) | t2) >>> 14) & 0x3ffffff
    h4 += (t3 >>> 8)
    if (currentBlockOffset == BLOCK_SIZE)        {
            h4 += (1 << 24) {
    }
    let tp0: Int64 = mul32x32_64(h0,r0) + mul32x32_64(h1,s4) + mul32x32_64(h2,s3) + mul32x32_64(h3,s2) + mul32x32_64(h4,s1)
    let tp1: Int64 = mul32x32_64(h0,r1) + mul32x32_64(h1,r0) + mul32x32_64(h2,s4) + mul32x32_64(h3,s3) + mul32x32_64(h4,s2)
    let tp2: Int64 = mul32x32_64(h0,r2) + mul32x32_64(h1,r1) + mul32x32_64(h2,r0) + mul32x32_64(h3,s4) + mul32x32_64(h4,s3)
    let tp3: Int64 = mul32x32_64(h0,r3) + mul32x32_64(h1,r2) + mul32x32_64(h2,r1) + mul32x32_64(h3,r0) + mul32x32_64(h4,s4)
    let tp4: Int64 = mul32x32_64(h0,r4) + mul32x32_64(h1,r3) + mul32x32_64(h2,r2) + mul32x32_64(h3,r1) + mul32x32_64(h4,r0)
    h0 = (int)tp0 & 0x3ffffff
    tp1 += (tp0 >>> 26)
    h1 = (int)tp1 & 0x3ffffff
    tp2 += (tp1 >>> 26)
    h2 = (int)tp2 & 0x3ffffff
    tp3 += (tp2 >>> 26)
    h3 = (int)tp3 & 0x3ffffff
    tp4 += (tp3 >>> 26)
    h4 = (int)tp4 & 0x3ffffff
    h0 += (int)(tp4 >>> 26) * 5
    h1 += (h0 >>> 26)
    h0 &= 0x3ffffff
    }

    public func doFinal(out: Array<final byte>, outOff: final int): Int64 {
    if (outOff + BLOCK_SIZE > out.size)        {
            throw new OutputLengthException("Output buffer is too short.") {
    }
    if (currentBlockOffset > 0)        {
            // Process padded final block
            processBlock() {
    }
    h1 += (h0 >>> 26)
    h0 &= 0x3ffffff
    h2 += (h1 >>> 26)
    h1 &= 0x3ffffff
    h3 += (h2 >>> 26)
    h2 &= 0x3ffffff
    h4 += (h3 >>> 26)
    h3 &= 0x3ffffff
    h0 += (h4 >>> 26) * 5
    h4 &= 0x3ffffff
    h1 += (h0 >>> 26)
    h0 &= 0x3ffffff
    int g0, g1, g2, g3, g4, b
    g0 = h0 + 5
    b = g0 >>> 26
    g0 &= 0x3ffffff
    g1 = h1 + b
    b = g1 >>> 26
    g1 &= 0x3ffffff
    g2 = h2 + b
    b = g2 >>> 26
    g2 &= 0x3ffffff
    g3 = h3 + b
    b = g3 >>> 26
    g3 &= 0x3ffffff
    g4 = h4 + b - (1 << 26)
    b = (g4 >>> 31) - 1
    let nb: Int64 = ~b
    h0 = (h0 & nb) | (g0 & b)
    h1 = (h1 & nb) | (g1 & b)
    h2 = (h2 & nb) | (g2 & b)
    h3 = (h3 & nb) | (g3 & b)
    h4 = (h4 & nb) | (g4 & b)
    long f0, f1, f2, f3
    f0 = (((h0       ) | (h1 << 26)) & 0xffffffffl) + (0xffffffffL & k0)
    f1 = (((h1 >>> 6 ) | (h2 << 20)) & 0xffffffffl) + (0xffffffffL & k1)
    f2 = (((h2 >>> 12) | (h3 << 14)) & 0xffffffffl) + (0xffffffffL & k2)
    f3 = (((h3 >>> 18) | (h4 << 8 )) & 0xffffffffl) + (0xffffffffL & k3)
    Pack.intToLittleEndian((int)f0, out, outOff)
    f1 += (f0 >>> 32)
    Pack.intToLittleEndian((int)f1, out, outOff + 4)
    f2 += (f1 >>> 32)
    Pack.intToLittleEndian((int)f2, out, outOff + 8)
    f3 += (f2 >>> 32)
    Pack.intToLittleEndian((int)f3, out, outOff + 12)
    reset()
    return BLOCK_SIZE
    }

    public func reset() {
    currentBlockOffset = 0
    h0 = h1 = h2 = h3 = h4 = 0
    }

    static public func mul32x32_64(i1: Int64, i2: Int64): Int64 {
    return (i1 & 0xFFFFFFFFL) * i2
    }

}