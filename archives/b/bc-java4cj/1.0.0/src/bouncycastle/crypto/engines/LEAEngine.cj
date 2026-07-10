// LEAEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.LEAEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Integers
use bouncycastle::util::Pack

class LEAEngine {

    public func init(pEncrypt: final boolean, pParams: final CipherParameters) {
    // Reject invalid parameters
    meters */        if (!(pParams instanceof KeyParameter))        {
            throw new IllegalArgumentException("Invalid parameter passed to LEA init - "
                + pParams.type.getName());
        }
    // Validate keyLength
    yLength */        final byte[] myKey = ((KeyParameter)pParams).getKey()
    final int myKeyLen = myKey.size
    if ((((myKeyLen << 1) % BLOCKSIZE) != 0)            || myKeyLen < BLOCKSIZE            || myKeyLen > (BLOCKSIZE << 1))        {
            throw new IllegalArgumentException("KeyBitSize must be 128, 192 or 256") {
    }
    // Generate the round keys
    nd keys */        forEncryption = pEncrypt
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), myKeyLen * 8, pParams, Utils.getPurpose(forEncryption)))
    generateRoundKeys(myKey)
    }

    public func reset() {
    // NoOp
    // NoOp
    }

    public func getAlgorithmName(): String {
    return "LEA"
    }

    public func getBlockSize(): Int64 {
    return BLOCKSIZE
    }

    public func processBlock(pInput: Array<final byte>, pInOff: final int, pOutput: Array<final byte>, pOutOff: final int): Int64 {
    // Check buffers
    uffers */        checkBuffer(pInput, pInOff, false)
    checkBuffer(pOutput, pOutOff, true)
    // Perform the encryption/decryption
    (if(ryption */        return forEncryption) { encryptBlock(pInput, pInOff, pOutput, pOutOff) } else { decryptBlock(pInput, pInOff, pOutput, pOutOff) })
    }

    static public func bufLength(pBuffer: Array<final byte>): Int64 {
    return (if(pBuffer == null) { 0 } else { pBuffer.size })
    }

    static public func checkBuffer(pBuffer: Array<final byte>, pOffset: final int, pOutput: final boolean) {
    // Access lengths
    engths */        final int myBufLen = bufLength(pBuffer)
    final int myLast = pOffset + BLOCKSIZE
    // Check for negative values and buffer overflow
    verflow */        final boolean badLen = pOffset < 0 || myLast < 0
    if (badLen || myLast > myBufLen)        {
            throw pOutput
                ? new OutputLengthException("Output buffer too short.")
                : new DataLengthException("Input buffer too short.") {
    }
    }

    public func encryptBlock(pInput: Array<final byte>, pInOff: final int, pOutput: Array<final byte>, pOutOff: final int): Int64 {
    // Load the bytes into the block
    block */        Pack.littleEndianToInt(pInput, pInOff, theBlock, 0, NUMWORDS)
    // Loop through the rounds
    rounds */        for (int i = 0; i < theRounds; i++)        {
            encryptRound(i);
        }
    // Output the bytes from the block
    e block */        Pack.intToLittleEndian(theBlock, pOutput, pOutOff)
    // Return # of bytes processed
    ocessed */        return BLOCKSIZE
    }

    public func encryptRound(pRound: final int) {
    final int[] myKeys = theRoundKeys[pRound]
    let myIndex: Int64 = (NUMWORDS - 1 + pRound) % NUMWORDS
    let myNextIndex: Int64 = leftIndex(myIndex)
    theBlock[myIndex] = ror32((theBlock[myNextIndex] ^ myKeys[KEY4]) + (theBlock[myIndex] ^ myKeys[KEY5]), ROT3)
    myIndex = myNextIndex
    myNextIndex = leftIndex(myIndex)
    theBlock[myIndex] = ror32((theBlock[myNextIndex] ^ myKeys[KEY2]) + (theBlock[myIndex] ^ myKeys[KEY3]), ROT5)
    myIndex = myNextIndex
    myNextIndex = leftIndex(myIndex)
    theBlock[myIndex] = rol32((theBlock[myNextIndex] ^ myKeys[KEY0]) + (theBlock[myIndex] ^ myKeys[KEY1]), ROT9)
    }

    static public func leftIndex(pIndex: final int): Int64 {
    return (if(pIndex == 0) { NUMWORDS - 1 } else { pIndex - 1 })
    }

    public func decryptBlock(pInput: Array<final byte>, pInOff: final int, pOutput: Array<final byte>, pOutOff: final int): Int64 {
    // Load the bytes into the block
    block */        Pack.littleEndianToInt(pInput, pInOff, theBlock, 0, NUMWORDS)
    // Loop through the rounds
    rounds */        for (int i = theRounds - 1; i >= 0; i--)        {
            decryptRound(i);
        }
    // Output the bytes from the block
    e block */        Pack.intToLittleEndian(theBlock, pOutput, pOutOff)
    // Return # of bytes processed
    ocessed */        return BLOCKSIZE
    }

    public func decryptRound(pRound: final int) {
    final int[] myKeys = theRoundKeys[pRound]
    let myPrevIndex: Int64 = pRound % NUMWORDS
    let myIndex: Int64 = rightIndex(myPrevIndex)
    theBlock[myIndex] = (ror32(theBlock[myIndex], ROT9) - (theBlock[myPrevIndex] ^ myKeys[KEY0])) ^ myKeys[KEY1]
    myPrevIndex = myIndex
    myIndex = rightIndex(myIndex)
    theBlock[myIndex] = (rol32(theBlock[myIndex], ROT5) - (theBlock[myPrevIndex] ^ myKeys[KEY2])) ^ myKeys[KEY3]
    myPrevIndex = myIndex
    myIndex = rightIndex(myIndex)
    theBlock[myIndex] = (rol32(theBlock[myIndex], ROT3) - (theBlock[myPrevIndex] ^ myKeys[KEY4])) ^ myKeys[KEY5]
    }

    static public func rightIndex(pIndex: final int): Int64 {
    return (if(pIndex == NUMWORDS - 1) { 0 } else { pIndex + 1 })
    }

    public func generateRoundKeys(pKey: Array<final byte>) {
    // Determine the rounds and allocate round keys
    d keys */        theRounds = (pKey.size >> 1) + BASEROUNDS
    theRoundKeys = new int[theRounds][NUMWORDS192]
    final int numWords = pKey.size / Integers.BYTES
    // Create and initialise working array
    g array */        final int[] myT = new int[numWords]
    Pack.littleEndianToInt(pKey, 0, myT, 0, numWords)
    // Switch on number of words in the key
    the key */        switch (numWords)        {
        case NUMWORDS128:
            generate128RoundKeys(myT);
            break;
        case NUMWORDS192:
            generate192RoundKeys(myT);
            break;
        case NUMWORDS256:
        default:
            generate256RoundKeys(myT);
            break;
        }
    }

    public func generate128RoundKeys(pWork: Array<final int>) {
    for (i in 0..theRounds) {
        final int myDelta = rol32(DELTA[i & MASK128], i)
        let j: Int64 = 0
        pWork[j] = rol32(pWork[j++] + myDelta, ROT1)
        pWork[j] = rol32(pWork[j] + rol32(myDelta, j++), ROT3)
        pWork[j] = rol32(pWork[j] + rol32(myDelta, j++), ROT6)
        pWork[j] = rol32(pWork[j] + rol32(myDelta, j), ROT11)
        final int[] myKeys = theRoundKeys[i]
        myKeys[KEY0] = pWork[KEY0]
        myKeys[KEY1] = pWork[KEY1]
        myKeys[KEY2] = pWork[KEY2]
        myKeys[KEY3] = pWork[KEY1]
        myKeys[KEY4] = pWork[KEY3]
        myKeys[KEY5] = pWork[KEY1]
    }
    }

    public func generate192RoundKeys(pWork: Array<final int>) {
    for (i in 0..theRounds) {
        final int myDelta = rol32(DELTA[i % NUMWORDS192], i)
        let j: Int64 = 0
        pWork[j] = rol32(pWork[j] + rol32(myDelta, j++), ROT1)
        pWork[j] = rol32(pWork[j] + rol32(myDelta, j++), ROT3)
        pWork[j] = rol32(pWork[j] + rol32(myDelta, j++), ROT6)
        pWork[j] = rol32(pWork[j] + rol32(myDelta, j++), ROT11)
        pWork[j] = rol32(pWork[j] + rol32(myDelta, j++), ROT13)
        pWork[j] = rol32(pWork[j] + rol32(myDelta, j++), ROT17)
        Array::copyOf(pWork,  j)
    }
    }

    public func generate256RoundKeys(pWork: Array<final int>) {
    let index: Int64 = 0
    for (i in 0..theRounds) {
        final int myDelta = rol32(DELTA[i & MASK256], i)
        final int[] myKeys = theRoundKeys[i]
        let j: Int64 = 0
        myKeys[j] = rol32(pWork[index & MASK256] + myDelta, ROT1)
        pWork[index++ & MASK256] = myKeys[j++]
        myKeys[j] = rol32(pWork[index & MASK256] + rol32(myDelta, j), ROT3)
        pWork[index++ & MASK256] = myKeys[j++]
        myKeys[j] = rol32(pWork[index & MASK256] + rol32(myDelta, j), ROT6)
        pWork[index++ & MASK256] = myKeys[j++]
        myKeys[j] = rol32(pWork[index & MASK256] + rol32(myDelta, j), ROT11)
        pWork[index++ & MASK256] = myKeys[j++]
        myKeys[j] = rol32(pWork[index & MASK256] + rol32(myDelta, j), ROT13)
        pWork[index++ & MASK256] = myKeys[j++]
        myKeys[j] = rol32(pWork[index & MASK256] + rol32(myDelta, j), ROT17)
        pWork[index++ & MASK256] = myKeys[j]
    }
    }

    static public func rol32(pValue: final int, pBits: final int): Int64 {
    return (pValue << pBits) | (pValue >>> (Integers.SIZE - pBits))
    }

    static public func ror32(pValue: final int, pBits: final int): Int64 {
    return (pValue >>> pBits) | (pValue << (Integers.SIZE - pBits))
    }

}