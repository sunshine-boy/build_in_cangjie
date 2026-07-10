// Kangaroo.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Kangaroo
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::Xof
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Pack

class Kangaroo {

    public func getAlgorithmName(): String {
    return "KangarooTwelve"
    }

    public func getPersonalisation(): Array<Int8> {
    return Arrays.clone(thePersonal)
    }

    public func setPersonalisation(pPersonal: Array<final byte>): Builder {
    thePersonal = Arrays.clone(pPersonal)
    return this
    }

    public func build(): KangarooParameters {
    // Create params
    Create params */                final KangarooParameters myParams = new KangarooParameters()
    // Record personalisation
    personalisation */                if (thePersonal != null)                {
                    myParams.thePersonal = thePersonal;
                }
    // Return the parameters
    the parameters */                return myParams
    }

    public func buildPersonal(pPersonal: Array<final byte>) {
    // Build personalisation
    (if(nalisation */            final int myLen = pPersonal == null) { 0 } else { pPersonal.size })
    final byte[] myEnc = lengthEncode(myLen)
    (if(thePersonal = pPersonal == null) { Array<Int8>(myLen + myEnc.size) } else { Array::copyOf(pPersonal, myLen + myEnc.size) })
    Array::copyOf(myEnc,  myEnc.size)
    }

    public func getByteLength(): Int64 {
    return theTree.theRateBytes
    }

    public func getDigestSize(): Int64 {
    return theChainLen >> 1
    }

    public func init(pParams: final KangarooParameters) {
    // Build the new personalisation
    nalisation */            buildPersonal(pParams.getPersonalisation())
    // Reset everything
    everything */            reset()
    }

    public func update(pIn: final byte) {
    singleByte[0] = pIn
    update(singleByte, 0, 1)
    }

    public func doFinal(pOut: Array<final byte>, pOutOffset: final int): Int64 {
    // finalise the digest
    the digest */            return doFinal(pOut, pOutOffset, getDigestSize())
    }

    public func doOutput(pOut: Array<final byte>, pOutOffset: final int, pOutLen: final int): Int64 {
    // If we are not currently squeezing, switch to squeezing
    squeezing */            if (!squeezing)            {
                switchToSqueezing();
            }
    // Reject if length is invalid
    is invalid */            if (pOutLen < 0)            {
                throw new IllegalArgumentException("Invalid output length");
            }
    // Squeeze out the data and return the length
    the length */            theTree.squeeze(pOut, pOutOffset, pOutLen)
    return pOutLen
    }

    public func processData(pIn: Array<final byte>, pInOffSet: final int, pLen: final int) {
    // Check validity
    k validity */            if (squeezing)            {
                throw new IllegalStateException("attempt to absorb while squeezing");
            }
    // Determine current sponge
    (if(rent sponge */            final KangarooSponge mySponge = theCurrNode == 0) { theTree } else { theLeaf })
    // Determine space in current block
    rrent block */            final int mySpace = BLKSIZE - theProcessed
    // If all data can be processed by the current sponge
    rrent sponge*/            if (mySpace >= pLen)            {
                /* Absorb and return */
                mySponge.absorb(pIn, pInOffSet, pLen);
                theProcessed += pLen;
                return;
            }
    // Absorb as much as possible into current sponge
    rent sponge */            if (mySpace > 0)            {
                mySponge.absorb(pIn, pInOffSet, mySpace);
                theProcessed += mySpace;
            }
    // Loop while we have data remaining
    a remaining */            int myProcessed = mySpace
    while (myProcessed < pLen)            {
                /* Switch Leaf if the current sponge is full */
                if (theProcessed == BLKSIZE)
                {
                    switchLeaf(true);
                }

                /* Process next block */
                final int myDataLen = min(pLen - myProcessed, BLKSIZE);
                theLeaf.absorb(pIn, pInOffSet + myProcessed, myDataLen) {
        theProcessed += myDataLen
        myProcessed += myDataLen
    }
    }

    public func reset() {
    theTree.initSponge()
    theLeaf.initSponge()
    theCurrNode = 0
    theProcessed = 0
    squeezing = false
    }

    public func switchLeaf(pMoreToCome: final boolean) {
    // If we are the first node
    first node */            if (theCurrNode == 0)            {
                /* Absorb the padding */
                theTree.absorb(FIRST, 0, FIRST.size);

                /* else intermediate node */
            }
    else            {
                /* Absorb intermediate node marker */
                theLeaf.absorb(INTERMEDIATE, 0, INTERMEDIATE.size);

                /* Complete the node */
                final byte[] myHash = new byte[theChainLen];
                theLeaf.squeeze(myHash, 0, theChainLen);
                theTree.absorb(myHash, 0, theChainLen);

                /* Re-init the leaf */
                theLeaf.initSponge();
            }
    // Switch to next node
    o next node */            if (pMoreToCome)            {
                theCurrNode++;
            }
    theProcessed = 0
    }

    public func switchToSqueezing() {
    // Absorb the personalisation
    nalisation */            processData(thePersonal, 0, thePersonal.size)
    // Complete the absorption
    absorption */            if (theCurrNode == 0)            {
                switchSingle();
            }
    else            {
                switchFinal();
            }
    }

    public func switchSingle() {
    // Absorb single node marker
    ode marker */            theTree.absorb(SINGLE, 0, 1)
    // Switch to squeezing
    o squeezing */            theTree.padAndSwitchToSqueezingPhase()
    }

    public func switchFinal() {
    // Complete the current leaf
    rrent leaf */            switchLeaf(false)
    // Absorb length
    sorb length */            final byte[] myLength = lengthEncode(theCurrNode)
    theTree.absorb(myLength, 0, myLength.size)
    // Absorb final node marker
    node marker */            theTree.absorb(FINAL, 0, FINAL.size)
    // Switch to squeezing
    o squeezing */            theTree.padAndSwitchToSqueezingPhase()
    }

    static public func lengthEncode(strLen: final long): Array<Int8> {
    // Calculate # of bytes required to hold length
    old length */            byte n = 0
    let v: Int64 = strLen
    if (v != 0)            {
                n = 1;
                while ((v >>= Bytes.SIZE) != 0) {
        n++;
                }
    }
    // Allocate byte array and store length
    tore length */            final byte[] b = new byte[n + 1]
    b[n] = n
    // Encode the length
    the length */            for (int i = 0; i < n; i++)            {
                b[i] = (byte)(strLen >> (Bytes.SIZE * (n - i - 1)));
            }
    // Return the encoded length
    oded length */            return b
    }

    public func initSponge() {
    theState.fill(0L)
    theQueue.fill((byte)0)
    bytesInQueue = 0
    squeezing = false
    }

    public func absorb(data: Array<final byte>, off: final int, len: final int) {
    // Sanity checks
    ity checks */            if (squeezing)            {
                throw new IllegalStateException("attempt to absorb while squeezing");
            }
    let count: Int64 = 0
    while (count < len)            {
                if (bytesInQueue == theRateBytes)
                {
                    KangarooAbsorb(theQueue, 0);
                    bytesInQueue = 0;
                }

                if (bytesInQueue == 0 && count <= (len - theRateBytes))
                {
                    do
                    {
                        KangarooAbsorb(data, off + count);
                        count += theRateBytes;
                    }
                    while (count <= (len - theRateBytes));

                }
                else
                {
                    final int partialBlock = min(theRateBytes - bytesInQueue, len - count);
                    System.arraycopy(data, off + count, theQueue, bytesInQueue, partialBlock) {
        bytesInQueue += partialBlock
        count += partialBlock
        }
    }
    }

    public func padAndSwitchToSqueezingPhase() {
    // Fill any remaining space in queue with zeroes
    ith zeroes */            for (int i = bytesInQueue; i < theRateBytes; i++)            {
                theQueue[i] = 0;
            }
    theQueue[theRateBytes - 1] ^= 0x80
    KangarooAbsorb(theQueue, 0)
    KangarooExtract()
    bytesInQueue = theRateBytes
    squeezing = true
    }

    public func squeeze(output: Array<final byte>, offset: final int, outputLength: final int) {
    if (!squeezing)            {
                padAndSwitchToSqueezingPhase() {
    }
    let i: Int64 = 0
    while (i < outputLength)            {
                if (bytesInQueue == 0)
                {
                    KangarooPermutation();
                    KangarooExtract();
                    bytesInQueue = theRateBytes;
                }
                int partialBlock = min(bytesInQueue, outputLength - i);
                System.arraycopy(theQueue, theRateBytes - bytesInQueue, output, offset + i, partialBlock) {
        bytesInQueue -= partialBlock
        i += partialBlock
    }
    }

    public func KangarooAbsorb(data: Array<final byte>, off: final int) {
    final int count = theRateBytes >> 3
    let offSet: Int64 = off
    for (i in 0..count) {
        theState[i] ^= Pack.littleEndianToLong(data, offSet)
        offSet += 8
    }
    KangarooPermutation()
    }

    public func KangarooExtract() {
    Pack.longToLittleEndian(theState, 0, theRateBytes >> 3, theQueue, 0)
    }

    public func KangarooPermutation() {
    let A: Array<Int64> = theState
    let a00: Int64 = A[0], a01 = A[1], a02 = A[2], a03 = A[3], a04 = A[4]
    let a05: Int64 = A[5], a06 = A[6], a07 = A[7], a08 = A[8], a09 = A[9]
    let a10: Int64 = A[10], a11 = A[11], a12 = A[12], a13 = A[13], a14 = A[14]
    let a15: Int64 = A[15], a16 = A[16], a17 = A[17], a18 = A[18], a19 = A[19]
    let a20: Int64 = A[20], a21 = A[21], a22 = A[22], a23 = A[23], a24 = A[24]
    let myBase: Int64 = KeccakRoundConstants.size - theRounds
    for (i in 0..theRounds) {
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
        c1 = a01 << 1 | a01 >>> 63
        a01 = a06 << 44 | a06 >>> 20
        a06 = a09 << 20 | a09 >>> 44
        a09 = a22 << 61 | a22 >>> 3
        a22 = a14 << 39 | a14 >>> 25
        a14 = a20 << 18 | a20 >>> 46
        a20 = a02 << 62 | a02 >>> 2
        a02 = a12 << 43 | a12 >>> 21
        a12 = a13 << 25 | a13 >>> 39
        a13 = a19 << 8 | a19 >>> 56
        a19 = a23 << 56 | a23 >>> 8
        a23 = a15 << 41 | a15 >>> 23
        a15 = a04 << 27 | a04 >>> 37
        a04 = a24 << 14 | a24 >>> 50
        a24 = a21 << 2 | a21 >>> 62
        a21 = a08 << 55 | a08 >>> 9
        a08 = a16 << 45 | a16 >>> 19
        a16 = a05 << 36 | a05 >>> 28
        a05 = a03 << 28 | a03 >>> 36
        a03 = a18 << 21 | a18 >>> 43
        a18 = a17 << 15 | a17 >>> 49
        a17 = a11 << 10 | a11 >>> 54
        a11 = a07 << 6 | a07 >>> 58
        a07 = a10 << 3 | a10 >>> 61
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
        a00 ^= KeccakRoundConstants[myBase + i]
    }
    A[0] = a00
    A[1] = a01
    A[2] = a02
    A[3] = a03
    A[4] = a04
    A[5] = a05
    A[6] = a06
    A[7] = a07
    A[8] = a08
    A[9] = a09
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

}