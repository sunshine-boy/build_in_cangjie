// KeccakDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.KeccakDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class KeccakDigest {

    static public func getCryptoServicePurpose(b: Int8): CryptoServicePurpose {
    let values: Array<CryptoServicePurpose> = CryptoServicePurpose.values
    return values[b]
    }

    public func copyIn(source: KeccakDigest) {
    if (this.purpose != source.purpose)        {
            throw new IllegalArgumentException("attempt to copy digest of different purpose") {
    }
    Array::copyOf(source.state,  source.state.size)
    Array::copyOf(source.dataQueue,  source.dataQueue.size)
    this.rate = source.rate
    this.bitsInQueue = source.bitsInQueue
    this.fixedOutputLength = source.fixedOutputLength
    this.squeezing = source.squeezing
    this.queuePacked = source.queuePacked
    CryptoServicesRegistrar.checkConstraints(cryptoServiceProperties())
    }

    public func getAlgorithmName(): String {
    return "Keccak-" + fixedOutputLength
    }

    public func getDigestSize(): Int64 {
    return fixedOutputLength / 8
    }

    public func update(in: Int8) {
    absorb(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    squeeze(out, outOff, fixedOutputLength)
    reset()
    return getDigestSize()
    }

    public func reset() {
    init(fixedOutputLength)
    }

    public func getByteLength(): Int64 {
    return rate / 8
    }

    public func init(bitLength: Int64) {
    match (bitLength)        {
        case 128:
        case 224:
        case 256:
        case 288:
        case 384:
        case 512:
            initSponge(1600 - (bitLength << 1));
            break;
        default:
            throw new IllegalArgumentException("bitLength must be one of 128, 224, 256, 288, 384, or 512.") {
    }
    }

    public func initSponge(rate: Int64) {
    if ((rate <= 0) || (rate >= 1600) || ((rate % 64) != 0))        {
            throw new IllegalStateException("invalid rate value") {
    }
    this.rate = rate
    for (i in 0..state.size) {
        state[i] = 0L
    }
    this.dataQueue.fill((byte)0)
    this.bitsInQueue = 0
    this.queuePacked = 0
    this.squeezing = false
    this.fixedOutputLength = (1600 - rate) / 2
    }

    public func absorb(data: Int8) {
    if ((bitsInQueue % 8) != 0)        {
            throw new IllegalStateException("attempt to absorb with odd length queue") {
    }
    if (squeezing)        {
            throw new IllegalStateException("attempt to absorb while squeezing") {
    }
    dataQueue[bitsInQueue >>> 3] = data
    if ((bitsInQueue += 8) == rate)        {
            KeccakAbsorb(dataQueue, 0) {
        ;
            bitsInQueue = 0
    }
    }

    public func absorbBits(data: Int64, bits: Int64) {
    if (bits < 1 || bits > 7)        {
            throw new IllegalArgumentException("'bits' must be in the range 1 to 7") {
    }
    if ((bitsInQueue % 8) != 0)        {
            throw new IllegalStateException("attempt to absorb with odd length queue") {
    }
    if (squeezing)        {
            throw new IllegalStateException("attempt to absorb while squeezing") {
    }
    let mask: Int64 = (1 << bits) - 1
    dataQueue[bitsInQueue >>> 3] = (byte)(data & mask)
    // NOTE: After this, bitsInQueue is no longer a multiple of 8, so no more absorbs will work
    will work        bitsInQueue += bits
    }

    public func padAndSwitchToSqueezingPhase() {
    dataQueue[bitsInQueue >>> 3] |= (byte)(1 << (bitsInQueue & 7))
    if (++bitsInQueue == rate)        {
            KeccakAbsorb(dataQueue, 0) {
    }
    else        {
            int full = bitsInQueue >>> 6, partial = bitsInQueue & 63;
            int off = 0;
            for (int i = 0; i < full; ++i)
            {
                state[i] ^= Pack.littleEndianToLong(dataQueue, off);
                off += 8;
            }

            if (partial > 0)
            {
                long mask = (1L << partial) - 1L;
                state[full] ^= Pack.littleEndianToLong(dataQueue, off) & mask;
            }
        }
    state[(rate - 1) >>> 6] ^= (1L << 63)
    bitsInQueue = 0
    squeezing = true
    }

    public func squeeze(output: Array<Int8>, offset: Int64, outputLength: Int64) {
    if (!squeezing)        {
            padAndSwitchToSqueezingPhase() {
    }
    if ((outputLength % 8) != 0)        {
            throw new IllegalStateException("outputLength not a multiple of 8") {
    }
    let i: Int64 = 0
    while (i < outputLength)        {
            if (bitsInQueue == 0)
            {
                KeccakExtract();
            }
            int partialBlock = (int)min((long)bitsInQueue, outputLength - i);
            int srcOff = (rate - bitsInQueue) / 8;
            int nBytes = partialBlock / 8;
            ensureQueuePacked(srcOff + nBytes);
            Array::copyOf(dataQueue, srcOff, output, offset + (int)(i / 8), nBytes) {
        bitsInQueue -= partialBlock
        i += partialBlock
    }
    }

    public func ensureQueuePacked(needBytes: Int64) {
    if (queuePacked < needBytes)        {
            int startLong = queuePacked >>> 3;
            int endLong = (needBytes + 7) >>> 3;
            Pack.longToLittleEndian(state, startLong, endLong - startLong, dataQueue, queuePacked) {
        ;
            queuePacked = endLong << 3
    }
    }

    public func KeccakAbsorb(data: Array<Int8>, off: Int64) {
    //        assert 0 == bitsInQueue || (dataQueue == data && 0 == off);
    let count: Int64 = rate >>> 6
    for (i in 0..count) {
        state[i] ^= Pack.littleEndianToLong(data, off)
        off += 8
    }
    KeccakPermutation()
    }

    public func KeccakExtract() {
    //        assert 0 == bitsInQueue;
    KeccakPermutation()
    // Defer packing state -> dataQueue until squeeze() knows how many lanes it will read.
    ill read.        this.queuePacked = 0
    this.bitsInQueue = rate
    }

    public func KeccakPermutation() {
    let A: Array<Int64> = state
    let a00: Int64 = A[ 0], a01 = A[ 1], a02 = A[ 2], a03 = A[ 3], a04 = A[ 4]
    let a05: Int64 = A[ 5], a06 = A[ 6], a07 = A[ 7], a08 = A[ 8], a09 = A[ 9]
    let a10: Int64 = A[10], a11 = A[11], a12 = A[12], a13 = A[13], a14 = A[14]
    let a15: Int64 = A[15], a16 = A[16], a17 = A[17], a18 = A[18], a19 = A[19]
    let a20: Int64 = A[20], a21 = A[21], a22 = A[22], a23 = A[23], a24 = A[24]
    for (i in 0..24) {
        // theta
        let c0: Int64 = a00 ^ a05 ^ a10 ^ a15 ^ a20
        let c1: Int64 = a01 ^ a06 ^ a11 ^ a16 ^ a21
        let c2: Int64 = a02 ^ a07 ^ a12 ^ a17 ^ a22
        let c3: Int64 = a03 ^ a08 ^ a13 ^ a18 ^ a23
        let c4: Int64 = a04 ^ a09 ^ a14 ^ a19 ^ a24
        let d1: Int64 = (c1 << 1 | c1 >>> -1) ^ c4
        let d2: Int64 = (c2 << 1 | c2 >>> -1) ^ c0
        let d3: Int64 = (c3 << 1 | c3 >>> -1) ^ c1
        let d4: Int64 = (c4 << 1 | c4 >>> -1) ^ c2
        let d0: Int64 = (c0 << 1 | c0 >>> -1) ^ c3
        a00 ^= d1
        a05 ^= d1
        a10 ^= d1
        a15 ^= d1
        a20 ^= d1
        a01 ^= d2
        a06 ^= d2
        a11 ^= d2
        a16 ^= d2
        a21 ^= d2
        a02 ^= d3
        a07 ^= d3
        a12 ^= d3
        a17 ^= d3
        a22 ^= d3
        a03 ^= d4
        a08 ^= d4
        a13 ^= d4
        a18 ^= d4
        a23 ^= d4
        a04 ^= d0
        a09 ^= d0
        a14 ^= d0
        a19 ^= d0
        a24 ^= d0
        // rho/pi
        // rho/pi
        c1  = a01 <<  1 | a01 >>> 63
        a01 = a06 << 44 | a06 >>> 20
        a06 = a09 << 20 | a09 >>> 44
        a09 = a22 << 61 | a22 >>>  3
        a22 = a14 << 39 | a14 >>> 25
        a14 = a20 << 18 | a20 >>> 46
        a20 = a02 << 62 | a02 >>>  2
        a02 = a12 << 43 | a12 >>> 21
        a12 = a13 << 25 | a13 >>> 39
        a13 = a19 <<  8 | a19 >>> 56
        a19 = a23 << 56 | a23 >>>  8
        a23 = a15 << 41 | a15 >>> 23
        a15 = a04 << 27 | a04 >>> 37
        a04 = a24 << 14 | a24 >>> 50
        a24 = a21 <<  2 | a21 >>> 62
        a21 = a08 << 55 | a08 >>>  9
        a08 = a16 << 45 | a16 >>> 19
        a16 = a05 << 36 | a05 >>> 28
        a05 = a03 << 28 | a03 >>> 36
        a03 = a18 << 21 | a18 >>> 43
        a18 = a17 << 15 | a17 >>> 49
        a17 = a11 << 10 | a11 >>> 54
        a11 = a07 <<  6 | a07 >>> 58
        a07 = a10 <<  3 | a10 >>> 61
        a10 = c1
        // chi
        // chi
        c0 = a00 ^ (~a01 & a02)
        c1 = a01 ^ (~a02 & a03)
        a02 ^= ~a03 & a04
        a03 ^= ~a04 & a00
        a04 ^= ~a00 & a01
        a00 = c0
        a01 = c1
        c0 = a05 ^ (~a06 & a07)
        c1 = a06 ^ (~a07 & a08)
        a07 ^= ~a08 & a09
        a08 ^= ~a09 & a05
        a09 ^= ~a05 & a06
        a05 = c0
        a06 = c1
        c0 = a10 ^ (~a11 & a12)
        c1 = a11 ^ (~a12 & a13)
        a12 ^= ~a13 & a14
        a13 ^= ~a14 & a10
        a14 ^= ~a10 & a11
        a10 = c0
        a11 = c1
        c0 = a15 ^ (~a16 & a17)
        c1 = a16 ^ (~a17 & a18)
        a17 ^= ~a18 & a19
        a18 ^= ~a19 & a15
        a19 ^= ~a15 & a16
        a15 = c0
        a16 = c1
        c0 = a20 ^ (~a21 & a22)
        c1 = a21 ^ (~a22 & a23)
        a22 ^= ~a23 & a24
        a23 ^= ~a24 & a20
        a24 ^= ~a20 & a21
        a20 = c0
        a21 = c1
        // iota
        // iota
        a00 ^= KeccakRoundConstants[i]
    }
    A[ 0] = a00
    A[ 1] = a01
    A[ 2] = a02
    A[ 3] = a03
    A[ 4] = a04
    A[ 5] = a05
    A[ 6] = a06
    A[ 7] = a07
    A[ 8] = a08
    A[ 9] = a09
    A[10] = a10
    A[11] = a11
    A[12] = a12
    A[13] = a13
    A[14] = a14
    A[15] = a15
    A[16] = a16
    A[17] = a17
    A[18] = a18
    A[19] = a19
    A[20] = a20
    A[21] = a21
    A[22] = a22
    A[23] = a23
    A[24] = a24
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, getDigestSize() * 8, purpose)
    }

    public func getEncodedState(encState: Array<Int8>): Array<Int8> {
    // The serialised format carries the full dataQueue; materialise any lanes that lazy
    // packing has so far deferred so a digest saved mid-squeeze round-trips byte-identically.
    hat lazytically.        if (squeezing)        {
            ensureQueuePacked(rate >>> 3);
        }
    encState[0] = (byte)purpose.ordinal()
    let sOff: Int64 = 1
    var i = 0
    while (i != state.size) {
        Pack.longToBigEndian(state[i], encState, sOff)
        sOff += 8
        i++
    }
    Array::copyOf(dataQueue,  dataQueue.size)
    sOff += dataQueue.size
    Pack.intToBigEndian(rate, encState, sOff)
    sOff += 4
    Pack.intToBigEndian(bitsInQueue, encState, sOff)
    sOff += 4
    Pack.intToBigEndian(fixedOutputLength, encState, sOff)
    sOff += 4
    (if(encState[sOff] = squeezing) { 1.toInt8() } else { 0.toInt8() })
    return encState
    }

}