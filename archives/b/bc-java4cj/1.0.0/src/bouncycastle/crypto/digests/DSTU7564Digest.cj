// DSTU7564Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.DSTU7564Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class DSTU7564Digest {

    public func copyIn(digest: DSTU7564Digest) {
    this.hashSize = digest.hashSize
    this.blockSize = digest.blockSize
    this.rounds = digest.rounds
    if (columns > 0 && columns == digest.columns)        {
            Array::copyOf(digest.state,  columns);
            System.arraycopy(digest.buf, 0, buf, 0, blockSize) {
    }
    else        {
            this.columns = digest.columns;
            this.state = Arrays.clone(digest.state);
            this.tempState1 = new long[columns];
            this.tempState2 = new long[columns];
            this.tempBuf = new long[columns];
            this.buf = Arrays.clone(digest.buf);
        }
    this.inputBlocks = digest.inputBlocks
    this.bufOff = digest.bufOff
    }

    public func getAlgorithmName(): String {
    return "DSTU7564"
    }

    public func getDigestSize(): Int64 {
    return hashSize
    }

    public func getByteLength(): Int64 {
    return blockSize
    }

    public func update(in: Int8) {
    buf[bufOff++] = in
    if (bufOff == blockSize)        {
            processBlock(buf, 0) {
        ;
            bufOff = 0;
            ++inputBlocks
    }
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    // Apply padding: terminator byte and 96-bit length field
    th field        {
            int inputBytes = bufOff;
            buf[bufOff++] = (byte)0x80;

            int lenPos = blockSize - 12;
            if (bufOff > lenPos)
            {
                while (bufOff < blockSize)
                {
                    buf[bufOff++] = 0;
                }
                bufOff = 0;
                processBlock(buf, 0);
            }

            while (bufOff < lenPos)
            {
                buf[bufOff++] = 0;
            }

            long c = ((inputBlocks & 0xFFFFFFFFL) * blockSize + inputBytes) << 3;
            Pack.intToLittleEndian((int)c, buf, bufOff);
            bufOff += 4;
            c >>>= 32;
            c += ((inputBlocks >>> 32) * blockSize) << 3;
            Pack.longToLittleEndian(c, buf, bufOff);
//            bufOff += 8;
            processBlock(buf, 0);
        }
    {
            Array::copyOf(state,  columns);

            P(tempState1);

            for (int col = 0; col < columns; ++col)
            {
                state[col] ^= tempState1[col];
            }
        }
    let neededColumns: Int64 = hashSize >>> 3
    for (col in 0..columns) {
        Pack.longToLittleEndian(state[col], out, outOff)
        outOff += 8
    }
    reset()
    return hashSize
    }

    public func reset() {
    state.fill(0L)
    state[0] = blockSize
    inputBlocks = 0
    bufOff = 0
    }

    public func processBlock(input: Array<Int8>, inOff: Int64) {
    let pos: Int64 = inOff
    for (col in 0..columns) {
        let word: Int64 = Pack.littleEndianToLong(input, pos)
        pos += 8
        tempState1[col] = state[col] ^ word
        tempState2[col] = word
    }
    P(tempState1)
    Q(tempState2)
    for (col in 0..columns) {
        state[col] ^= tempState1[col] ^ tempState2[col]
    }
    }

    public func P(s: Array<Int64>) {
    for (round in 0..rounds) {
        let rc: Int64 = round
        // AddRoundConstants
        ndConstants */            for (int col = 0; col < columns; ++col)            {
                s[col] ^= rc;
                rc += 0x10L;
            }
        // shiftRows + subBytes + mixColumns, fused into T-table lookups
        ble lookups */            transform(s)
    }
    }

    public func Q(s: Array<Int64>) {
    for (round in 0..rounds) {
        // AddRoundConstantsQ
        let rc: Int64 = ((long)(((columns - 1) << 4) ^ round) << 56) | 0x00F0F0F0F0F0F0F3L
        for (col in 0..columns) {
            s[col] += rc
            rc -= 0x1000000000000000L
        }
        // shiftRows + subBytes + mixColumns, fused into T-table lookups
        ble lookups */            transform(s)
    }
    }

    public func transform(s: Array<Int64>) {
    let t: Array<Int64> = tempBuf
    Array::copyOf(s,  columns)
    let mask: Int64 = columns - 1
    let s7: Int64 = (if(columns == NB_512) { 7 } else { 11 })
    for (col in 0..columns) {
        s[col] = T0[(int)t[col] & 0xFF]                ^ T1[(int)(t[(col - 1) & mask] >>> 8) & 0xFF]                ^ T2[(int)(t[(col - 2) & mask] >>> 16) & 0xFF]                ^ T3[(int)(t[(col - 3) & mask] >>> 24) & 0xFF]                ^ T4[(int)(t[(col - 4) & mask] >>> 32) & 0xFF]                ^ T5[(int)(t[(col - 5) & mask] >>> 40) & 0xFF]                ^ T6[(int)(t[(col - 6) & mask] >>> 48) & 0xFF]                ^ T7[(int)(t[(col - s7) & mask] >>> 56) & 0xFF]
    }
    }

    static public func mixColumn(c: Int64): Int64 {
    //        // Calculate column multiplied by powers of 'x'
    //        long x0 = c;
    //        long x1 = ((x0 & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((x0 & 0x8080808080808080L) >>> 7) * 0x1DL);
    //        long x2 = ((x1 & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((x1 & 0x8080808080808080L) >>> 7) * 0x1DL);
    //        long x3 = ((x2 & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((x2 & 0x8080808080808080L) >>> 7) * 0x1DL);
    //
    //        // Calculate products with circulant matrix from (0x01, 0x01, 0x05, 0x01, 0x08, 0x06, 0x07, 0x04)
    //        long m0 = x0;
    //        long m1 = x0;
    //        long m2 = x0 ^ x2;
    //        long m3 = x0;
    //        long m4 = x3;
    //        long m5 = x1 ^ x2;
    //        long m6 = x0 ^ x1 ^ x2;
    //        long m7 = x2;
    //
    //        // Assemble the rotated products
    //        return m0
    //            ^ rotate(8, m1)
    //            ^ rotate(16, m2)
    //            ^ rotate(24, m3)
    //            ^ rotate(32, m4)
    //            ^ rotate(40, m5)
    //            ^ rotate(48, m6)
    //            ^ rotate(56, m7);
    // Multiply elements by 'x'
    ts by 'x'        long x1 = ((c & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((c & 0x8080808080808080L) >>> 7) * 0x1DL)
    long u, v
    u  = rotate(8, c) ^ c
    u ^= rotate(16, u)
    u ^= rotate(48, c)
    v  = u ^ c ^ x1
    // Multiply elements by 'x^2'
    by 'x^2'        v  = ((v & 0x3F3F3F3F3F3F3F3FL) << 2) ^ (((v & 0x8080808080808080L) >>> 6) * 0x1DL) ^ (((v & 0x4040404040404040L) >>> 6) * 0x1DL)
    return u ^ rotate(32, v) ^ rotate(40, x1) ^ rotate(48, x1)
    }

    static public func rotate(n: Int64, x: Int64): Int64 {
    return (x >>> n) | (x << -n)
    }

    public func copy(): Memoable {
    return DSTU7564Digest(this)
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, 256, purpose)
    }

}