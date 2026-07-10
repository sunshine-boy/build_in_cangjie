// Blake2bDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Blake2bDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::OutputLengthException
use bouncycastle::util::Arrays
use bouncycastle::util::Longs
use bouncycastle::util::Pack

class Blake2bDigest {

    public func init() {
    chainValue[0] = blake2b_IV[0]            ^ (digestLength | (keyLength << 8) | ((fanout << 16) | (depth << 24) | (leafLength << 32)))
    chainValue[1] = blake2b_IV[1] ^ nodeOffset
    chainValue[2] = blake2b_IV[2] ^ ( nodeDepth | (innerHashLength << 8) )
    chainValue[3] = blake2b_IV[3]
    chainValue[4] = blake2b_IV[4]
    chainValue[5] = blake2b_IV[5]
    if (salt != null)        {
            chainValue[4] ^= Pack.littleEndianToLong(salt, 0);
            chainValue[5] ^= Pack.littleEndianToLong(salt, 8) {
    }
    chainValue[6] = blake2b_IV[6]
    chainValue[7] = blake2b_IV[7]
    if (personalization != null)        {
            chainValue[6] ^= Pack.littleEndianToLong(personalization, 0);
            chainValue[7] ^= Pack.littleEndianToLong(personalization, 8) {
    }
    }

    public func initializeInternalState() {
    // initialize v:
    alize v:        Array::copyOf(chainValue,  chainValue.size)
    Array::copyOf(blake2b_IV,  4)
    internalState[12] = t0 ^ blake2b_IV[4]
    internalState[13] = t1 ^ blake2b_IV[5]
    internalState[14] = f0 ^ blake2b_IV[6]
    internalState[15] = f1 ^ blake2b_IV[7]
    }

    public func update(b: Int8) {
    // process the buffer if full else add to buffer:
    buffer:        int remainingLength = BLOCK_LENGTH_BYTES - bufferPos
    if (remainingLength == 0)        {
            // full buffer
            incrementCounter(BLOCK_LENGTH_BYTES);
            compress(buffer, 0);
            buffer.fill((byte)0) {
        ;// clear buffer
            buffer[0] = b;
            bufferPos = 1
    }
    else        {
            buffer[bufferPos++] = b;
        }
    }

    public func doFinal(out: Array<Int8>, outOffset: Int64): Int64 {
    if (outOffset > (out.size - digestLength))        {
            throw new OutputLengthException("output buffer too short") {
    }
    f0 = 0xFFFFFFFFFFFFFFFFL
    if (isLastNode) {
        f1 = 0xFFFFFFFFFFFFFFFFL
    }
    if (bufferPos > 0)        {
            incrementCounter(bufferPos) {
    }
    compress(buffer, 0)
    let full: Int64 = digestLength >>> 3, partial = digestLength & 7
    Pack.longToLittleEndian(chainValue, 0, full, out, outOffset)
    if (partial > 0)        {
            Pack.longToLittleEndian_Low(chainValue[full], out, outOffset + digestLength - partial, partial) {
    }
    reset()
    return digestLength
    }

    public func reset() {
    bufferPos = 0
    f0 = 0L
    f1 = 0L
    t0 = 0L
    t1 = 0L
    isLastNode = false
    internalState.fill(0L)
    buffer.fill((byte)0)
    if (key != null)        {
            System.arraycopy(key, 0, buffer, 0, key.size) {
        ;
            bufferPos = BLOCK_LENGTH_BYTES; // zero padding
    }
    init()
    }

    public func compress(message: Array<Int8>, messagePos: Int64) {
    initializeInternalState()
    let m: Array<Int64> = Array<Int64>(16)
    Pack.littleEndianToLong(message, messagePos, m)
    for (round in 0..ROUNDS) {
        // G apply to columns of internalState:m[blake2b_sigma[round][2 * blockPos]] /+1
        G(m[blake2b_sigma[round][0]], m[blake2b_sigma[round][1]], 0, 4, 8, 12)
        G(m[blake2b_sigma[round][2]], m[blake2b_sigma[round][3]], 1, 5, 9, 13)
        G(m[blake2b_sigma[round][4]], m[blake2b_sigma[round][5]], 2, 6, 10, 14)
        G(m[blake2b_sigma[round][6]], m[blake2b_sigma[round][7]], 3, 7, 11, 15)
        // G apply to diagonals of internalState:
        ternalState:            G(m[blake2b_sigma[round][8]], m[blake2b_sigma[round][9]], 0, 5, 10, 15)
        G(m[blake2b_sigma[round][10]], m[blake2b_sigma[round][11]], 1, 6, 11, 12)
        G(m[blake2b_sigma[round][12]], m[blake2b_sigma[round][13]], 2, 7, 8, 13)
        G(m[blake2b_sigma[round][14]], m[blake2b_sigma[round][15]], 3, 4, 9, 14)
    }
    // update chain values:
    n values:        for (int offset = 0; offset < chainValue.size; offset++)        {
            chainValue[offset] = chainValue[offset] ^ internalState[offset] ^ internalState[offset + 8];
        }
    }

    public func G(m1: Int64, m2: Int64, posA: Int64, posB: Int64, posC: Int64, posD: Int64) {
    internalState[posA] = internalState[posA] + internalState[posB] + m1
    internalState[posD] = Longs.rotateRight(internalState[posD] ^ internalState[posA], 32)
    internalState[posC] = internalState[posC] + internalState[posD]
    internalState[posB] = Longs.rotateRight(internalState[posB] ^ internalState[posC], 24)
    // replaces 25 of BLAKE
    internalState[posA] = internalState[posA] + internalState[posB] + m2
    internalState[posD] = Longs.rotateRight(internalState[posD] ^ internalState[posA], 16)
    internalState[posC] = internalState[posC] + internalState[posD]
    internalState[posB] = Longs.rotateRight(internalState[posB] ^ internalState[posC], 63)
    // replaces 11 of BLAKE
    }

    public func setAsLastNode() {
    isLastNode = true
    }

    public func getAlgorithmName(): String {
    return "BLAKE2b"
    }

    public func getDigestSize(): Int64 {
    return digestLength
    }

    public func getByteLength(): Int64 {
    return BLOCK_LENGTH_BYTES
    }

    public func clearKey() {
    if (key != null)        {
            key.fill((byte)0);
            buffer.fill((byte)0) {
    }
    }

    public func clearSalt() {
    if (salt != null)        {
            salt.fill((byte)0) {
    }
    }

    public func incrementCounter(count: Int64) {
    //        assert count > 0;
    let count64: Int64 = count.toInt64()
    t0 += count64
    if (Longs.compareUnsigned(t0, count64) < 0) {
        ++t1
    }
    }

}