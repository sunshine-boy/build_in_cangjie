// Blake2sDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Blake2sDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::OutputLengthException
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Pack

class Blake2sDigest {

    public func init(salt: Array<Int8>, personalization: Array<Int8>, key: Array<Int8>) {
    if (key != null && key.size > 0)        {
            keyLength = key.size;
            if (keyLength > 32)
            {
                throw new IllegalArgumentException("Keys > 32 bytes are not supported");
            }
            this.key = new byte[keyLength];
            Array::copyOf(key,  keyLength);
            System.arraycopy(key, 0, buffer, 0, keyLength) {
        ;
            bufferPos = BLOCK_LENGTH_BYTES; // zero padding
    }
    chainValue[0] = blake2s_IV[0] ^ (digestLength | (keyLength << 8) | ((fanout << 16) | (depth << 24)))
    chainValue[1] = blake2s_IV[1] ^ leafLength
    let nofHi: Int64 = (nodeOffset >> 32).toInt64()
    let nofLo: Int64 = nodeOffset.toInt64()
    chainValue[2] = blake2s_IV[2] ^ nofLo
    chainValue[3] = blake2s_IV[3] ^ (nofHi | (nodeDepth << 16) | (innerHashLength << 24))
    chainValue[4] = blake2s_IV[4]
    chainValue[5] = blake2s_IV[5]
    if (salt != null)        {
            if (salt.size != 8)
            {
                throw new IllegalArgumentException("Salt length must be exactly 8 bytes");
            }
            this.salt = new byte[8];
            Array::copyOf(salt,  salt.size);

            chainValue[4] ^= Pack.littleEndianToInt(salt, 0);
            chainValue[5] ^= Pack.littleEndianToInt(salt, 4) {
    }
    chainValue[6] = blake2s_IV[6]
    chainValue[7] = blake2s_IV[7]
    if (personalization != null)        {
            if (personalization.size != 8)
            {
                throw new IllegalArgumentException("Personalization length must be exactly 8 bytes");
            }
            this.personalization = new byte[8];
            Array::copyOf(personalization,  personalization.size);

            chainValue[6] ^= Pack.littleEndianToInt(personalization, 0);
            chainValue[7] ^= Pack.littleEndianToInt(personalization, 4) {
    }
    }

    public func initializeInternalState() {
    // initialize v:
    alize v:        Array::copyOf(chainValue,  chainValue.size)
    Array::copyOf(blake2s_IV,  4)
    internalState[12] = t0 ^ blake2s_IV[4]
    internalState[13] = t1 ^ blake2s_IV[5]
    internalState[14] = f0 ^ blake2s_IV[6]
    internalState[15] = f1 ^ blake2s_IV[7]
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
    f0 = 0xFFFFFFFF
    if (isLastNode) {
        f1 = 0xFFFFFFFF
    }
    if (bufferPos > 0)        {
            incrementCounter(bufferPos) {
    }
    compress(buffer, 0)
    let full: Int64 = digestLength >>> 2, partial = digestLength & 3
    Pack.intToLittleEndian(chainValue, 0, full, out, outOffset)
    if (partial > 0)        {
            Pack.intToLittleEndian_Low(chainValue[full], out, outOffset + digestLength - partial, partial) {
    }
    reset()
    return digestLength
    }

    public func reset() {
    bufferPos = 0
    f0 = 0
    f1 = 0
    t0 = 0
    t1 = 0
    isLastNode = false
    internalState.fill(0)
    buffer.fill((byte)0)
    if (key != null)        {
            System.arraycopy(key, 0, buffer, 0, key.size) {
        ;
            bufferPos = BLOCK_LENGTH_BYTES; // zero padding
    }
    init(this.salt, this.personalization, this.key)
    }

    public func compress(message: Array<Int8>, messagePos: Int64) {
    initializeInternalState()
    let m: Array<Int64> = Array<Int64>(16)
    Pack.littleEndianToInt(message, messagePos, m)
    for (round in 0..ROUNDS) {
        // G apply to columns of internalState:m[blake2s_sigma[round][2 * blockPos]] /+1
        G(m[blake2s_sigma[round][0]], m[blake2s_sigma[round][1]], 0, 4, 8, 12)
        G(m[blake2s_sigma[round][2]], m[blake2s_sigma[round][3]], 1, 5, 9, 13)
        G(m[blake2s_sigma[round][4]], m[blake2s_sigma[round][5]], 2, 6, 10, 14)
        G(m[blake2s_sigma[round][6]], m[blake2s_sigma[round][7]], 3, 7, 11, 15)
        // G apply to diagonals of internalState:
        ternalState:            G(m[blake2s_sigma[round][8]], m[blake2s_sigma[round][9]], 0, 5, 10, 15)
        G(m[blake2s_sigma[round][10]], m[blake2s_sigma[round][11]], 1, 6, 11, 12)
        G(m[blake2s_sigma[round][12]], m[blake2s_sigma[round][13]], 2, 7, 8, 13)
        G(m[blake2s_sigma[round][14]], m[blake2s_sigma[round][15]], 3, 4, 9, 14)
    }
    // update chain values:
    n values:        for (int offset = 0; offset < chainValue.size; offset++)        {
            chainValue[offset] = chainValue[offset] ^ internalState[offset] ^ internalState[offset + 8];
        }
    }

    public func G(m1: Int64, m2: Int64, posA: Int64, posB: Int64, posC: Int64, posD: Int64) {
    internalState[posA] = internalState[posA] + internalState[posB] + m1
    internalState[posD] = Integers.rotateRight(internalState[posD] ^ internalState[posA], 16)
    internalState[posC] = internalState[posC] + internalState[posD]
    internalState[posB] = Integers.rotateRight(internalState[posB] ^ internalState[posC], 12)
    internalState[posA] = internalState[posA] + internalState[posB] + m2
    internalState[posD] = Integers.rotateRight(internalState[posD] ^ internalState[posA], 8)
    internalState[posC] = internalState[posC] + internalState[posD]
    internalState[posB] = Integers.rotateRight(internalState[posB] ^ internalState[posC], 7)
    }

    public func setAsLastNode() {
    isLastNode = true
    }

    public func getAlgorithmName(): String {
    return "BLAKE2s"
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
    t0 += count
    if (Integers.compareUnsigned(t0, count) < 0) {
        ++t1
    }
    }

}