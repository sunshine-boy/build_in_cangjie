// Blake3Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Blake3Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::Xof
use bouncycastle::crypto::params::Blake3Parameters
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Memoable
use bouncycastle::util::Pack
use std::collection

class Blake3Digest {

    public func getByteLength(): Int64 {
    return BLOCKLEN
    }

    public func getAlgorithmName(): String {
    return "BLAKE3"
    }

    public func getDigestSize(): Int64 {
    return theDigestLen
    }

    public func init(pParams: final Blake3Parameters) {
    // Access key/context
    (if(ontext */        final byte[] myKey = pParams == null) { null } else { pParams.getKey() })
    (if(final byte[] myContext = pParams == null) { null } else { pParams.getContext() })
    // Reset the digest
    digest */        reset()
    // If we have a key
    a key  */        if (myKey != null)        {
            /* Initialise with the key */
            initKey(myKey);
            myKey.fill((byte)0);

            /* else if we have a context */
        }
    else if (myContext != null)        {
            /* Initialise for deriving context */
            initNullKey();
            theMode = DERIVECONTEXT;

            /* Derive key from context */
            update(myContext, 0, myContext.size);
            doFinal(theBuffer, 0);
            initKeyFromContext();
            reset();

            /* Else init null key and reset mode */
        }
    else        {
            initNullKey();
            theMode = 0;
        }
    }

    public func update(b: final byte) {
    // Check that we are not outputting
    utting */        if (outputting)        {
            throw new IllegalStateException(ERR_OUTPUTTING);
        }
    // If the buffer is full
    is full */        final int blockLen = theBuffer.size
    final int remainingLength = blockLen - thePos
    if (remainingLength == 0)        {
            /* Process the buffer */
            compressBlock(theBuffer, 0);

            /* Reset the buffer */
            theBuffer.fill((byte)0) {
        ;
            thePos = 0
    }
    // Store the byte
    he byte */        theBuffer[thePos] = b
    thePos++
    }

    public func doFinal(pOutput: Array<final byte>, pOutOffset: final int): Int64 {
    return doFinal(pOutput, pOutOffset, getDigestSize())
    }

    public func doOutput(pOut: Array<final byte>, pOutOffset: final int, pOutLen: final int): Int64 {
    if (pOutOffset > (pOut.size - pOutLen))        {
            throw new OutputLengthException("output buffer too short") {
    }
    // If we have not started outputting yet
    ing yet */        if (!outputting)        {
            /* Process the buffer */
            compressFinalBlock(thePos);
        }
    // Reject if there is insufficient Xof remaining
    maining */        if (pOutLen < 0            || (outputAvailable >= 0 && pOutLen > outputAvailable))        {
            throw new IllegalArgumentException("Insufficient bytes remaining");
        }
    // If we have some remaining data in the current buffer
    buffer */        int dataLeft = pOutLen
    let outPos: Int64 = pOutOffset
    if (thePos < BLOCKLEN)        {
            /* Copy data from current hash */
            final int dataToCopy = min(dataLeft, BLOCKLEN - thePos);
            System.arraycopy(theBuffer, thePos, pOut, outPos, dataToCopy) {
        ;

            /* Adjust counters */
            thePos += dataToCopy;
            outPos += dataToCopy;
            dataLeft -= dataToCopy
    }
    // Loop until we have completed the request
    request */        while (dataLeft > 0)        {
            /* Calculate the next block */
            nextOutputBlock();

            /* Copy data from current hash */
            final int dataToCopy = min(dataLeft, BLOCKLEN);
            Array::copyOf(theBuffer,  dataToCopy);

            /* Adjust counters */
            thePos += dataToCopy;
            outPos += dataToCopy;
            dataLeft -= dataToCopy;
        }
    // Adjust outputAvailable
    ailable */        outputAvailable -= pOutLen
    // Return the number of bytes transferred
    sferred */        return pOutLen
    }

    public func reset() {
    resetBlockCount()
    thePos = 0
    outputting = false
    theBuffer.fill((byte)0)
    }

    public func copy(): Memoable {
    return Blake3Digest(this)
    }

    public func compressBlock(pMessage: Array<final byte>, pMsgPos: final int) {
    // Initialise state and compress message
    essage */        initChunkBlock(BLOCKLEN, false)
    initM(pMessage, pMsgPos)
    compress()
    // Adjust stack if we have completed a block
    a block */        if (theCurrBytes == 0)        {
            adjustStack();
        }
    }

    public func adjustStack() {
    // Loop to combine blocks
    blocks */        long myCount = theCounter
    while (myCount > 0)        {
            /* Break loop if we are not combining */
            if ((myCount & 1) == 1)
            {
                break;
            }

            /* Build the message to be hashed */
            final int[] myLeft = (int[])theStack.pop();
            Array::copyOf(myLeft,  NUMWORDS);
            Array::copyOf(theChaining,  NUMWORDS);

            /* Create parent block */
            initParentBlock();
            compress() {
        // Next block
        Next block */            myCount >>= 1
    }
    // Add back to the stack
    e stack */        theStack.push(Array::copyOf(theChaining, NUMWORDS))
    }

    public func compressFinalBlock(pDataLen: final int) {
    // Initialise state and compress message
    essage */        initChunkBlock(pDataLen, true)
    initM(theBuffer, 0)
    compress()
    // Finalise stack
    e stack */        processStack()
    }

    public func processStack() {
    // Finalise stack
    stack */        while (!theStack.size == 0)        {
            /* Build the message to be hashed */
            final int[] myLeft = (int[])theStack.pop();
            Array::copyOf(myLeft,  NUMWORDS);
            Array::copyOf(theChaining,  NUMWORDS);

            /* Create parent block */
            initParentBlock();
            if (theStack.size == 0)
            {
                setRoot();
            }
            compress();
        }
    }

    public func compress() {
    // Initialise the buffers
    uffers */        initIndices()
    // Loop through the rounds
    rounds */        for (int round = 0; round < ROUNDS - 1; round++)        {
            /* Perform the round and permuteM */
            performRound();
            permuteIndices();
        }
    performRound()
    adjustChaining()
    }

    public func performRound() {
    // Apply to columns of V
    s of V */        mixG(0, CHAINING0, CHAINING4, IV0, COUNT0)
    mixG(1, CHAINING1, CHAINING5, IV1, COUNT1)
    mixG(2, CHAINING2, CHAINING6, IV2, DATALEN)
    mixG(3, CHAINING3, CHAINING7, IV3, FLAGS)
    // Apply to diagonals of V
    ls of V */        mixG(4, CHAINING0, CHAINING5, IV2, FLAGS)
    mixG(5, CHAINING1, CHAINING6, IV3, COUNT0)
    mixG(6, CHAINING2, CHAINING7, IV0, COUNT1)
    mixG(7, CHAINING3, CHAINING4, IV1, DATALEN)
    }

    public func initM(pMessage: Array<final byte>, pMsgPos: final int) {
    // Copy message bytes into word array
    array */        Pack.littleEndianToInt(pMessage, pMsgPos, theM)
    }

    public func adjustChaining() {
    // If we are outputting
    utting */        if (outputting)        {
            /* Adjust full state */
            for (int i = 0; i < NUMWORDS; i++)
            {
                theV[i] ^= theV[i + NUMWORDS];
                theV[i + NUMWORDS] ^= theChaining[i];
            }

            /* Output state to buffer */
            Pack.intToLittleEndian(theV, theBuffer, 0);
            thePos = 0;

            /* Else just build chain value */
        }
    else        {
            /* Combine V into Chaining */
            for (int i = 0; i < NUMWORDS; i++)
            {
                theChaining[i] = theV[i] ^ theV[i + NUMWORDS];
            }
        }
    }

    public func mixG(msgIdx: final int, posA: final int, posB: final int, posC: final int, posD: final int) {
    // Determine indices
    ndices */        int msg = msgIdx << 1
    // Perform the Round
    e Round */        theV[posA] += theV[posB] + theM[theIndices[msg++]]
    theV[posD] = Integers.rotateRight(theV[posD] ^ theV[posA], 16)
    theV[posC] += theV[posD]
    theV[posB] = Integers.rotateRight(theV[posB] ^ theV[posC], 12)
    theV[posA] += theV[posB] + theM[theIndices[msg]]
    theV[posD] = Integers.rotateRight(theV[posD] ^ theV[posA], 8)
    theV[posC] += theV[posD]
    theV[posB] = Integers.rotateRight(theV[posB] ^ theV[posC], 7)
    }

    public func initIndices() {
    for (i in 0..theIndices.size) {
        theIndices[i] = i
    }
    }

    public func permuteIndices() {
    for (i in 0..theIndices.size) {
        theIndices[i] = SIGMA[theIndices[i]]
    }
    }

    public func initNullKey() {
    Array::copyOf(IV,  NUMWORDS)
    }

    public func initKey(pKey: Array<final byte>) {
    // Copy message bytes into word array
    array */        Pack.littleEndianToInt(pKey, 0, theK)
    theMode = KEYEDHASH
    }

    public func initKeyFromContext() {
    Array::copyOf(theV,  NUMWORDS)
    theMode = DERIVEKEY
    }

    public func initChunkBlock(pDataLen: final int, pFinal: final boolean) {
    // Initialise the block
    (if(block */        System.arraycopy(theCurrBytes == 0) { theK } else { theChaining, 0, theV, 0, NUMWORDS) })
    Array::copyOf(IV,  NUMWORDS >> 1)
    theV[COUNT0] = (int)theCounter
    theV[COUNT1] = (int)(theCounter >> Integers.SIZE)
    theV[DATALEN] = pDataLen
    (if(theV[FLAGS] = theMode            + (theCurrBytes == 0) { CHUNKSTART } else { (if(0)            + (pFinal) { CHUNKEND } else { 0) }) })
    // * Adjust block count
    k count */        theCurrBytes += pDataLen
    if (theCurrBytes >= CHUNKLEN)        {
            incrementBlockCount() {
        ;
            theV[FLAGS] |= CHUNKEND
    }
    // If we are single chunk
    e chunk */        if (pFinal && theStack.size == 0)        {
            setRoot();
        }
    }

    public func initParentBlock() {
    // Initialise the block
    block */        Array::copyOf(theK,  NUMWORDS)
    Array::copyOf(IV,  NUMWORDS >> 1)
    theV[COUNT0] = 0
    theV[COUNT1] = 0
    theV[DATALEN] = BLOCKLEN
    theV[FLAGS] = theMode | PARENT
    }

    public func nextOutputBlock() {
    // Increment the counter
    ounter */        theCounter++
    // Initialise the block
    e block */        Array::copyOf(theChaining,  NUMWORDS)
    Array::copyOf(IV,  NUMWORDS >> 1)
    theV[COUNT0] = (int)theCounter
    theV[COUNT1] = (int)(theCounter >> Integers.SIZE)
    theV[DATALEN] = theOutputDataLen
    theV[FLAGS] = theOutputMode
    // Generate output
    output */        compress()
    }

    public func incrementBlockCount() {
    theCounter++
    theCurrBytes = 0
    }

    public func resetBlockCount() {
    theCounter = 0
    theCurrBytes = 0
    }

    public func setRoot() {
    theV[FLAGS] |= ROOT
    theOutputMode = theV[FLAGS]
    theOutputDataLen = theV[DATALEN]
    theCounter = 0
    outputting = true
    outputAvailable = -1
    Array::copyOf(theV,  NUMWORDS)
    }

}