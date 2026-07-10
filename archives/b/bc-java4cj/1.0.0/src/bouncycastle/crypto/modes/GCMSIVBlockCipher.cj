// GCMSIVBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.GCMSIVBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::modes::gcm::GCMMultiplier
use bouncycastle::crypto::modes::gcm::Tables4kGCMMultiplier
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Integers
use bouncycastle::util::Longs
use bouncycastle::util::Pack
use std::io

class GCMSIVBlockCipher {

    public func getUnderlyingCipher(): BlockCipher {
    return theCipher
    }

    public func init(pEncrypt: final boolean, cipherParameters: final CipherParameters) {
    // Set defaults
    efaults */         byte[] myInitialAEAD = null
    var myNonce: Array<Int8>? = null
    var myKey: KeyParameter? = null
    // Access parameters
    rameters */         if (cipherParameters instanceof AEADParameters)         {
             final AEADParameters myAEAD = (AEADParameters) cipherParameters;
             myInitialAEAD = myAEAD.getAssociatedText();
             myNonce = myAEAD.getNonce();
             myKey = myAEAD.getKey();
         }
    else if (cipherParameters instanceof ParametersWithIV)         {
             final ParametersWithIV myParms = (ParametersWithIV) cipherParameters;
             myNonce = myParms.getIV();
             myKey = (KeyParameter) myParms.getParameters();
         }
    else         {
             throw new IllegalArgumentException("invalid parameters passed to GCM-SIV");
         }
    // Check nonceSize
    onceSize */         if (myNonce == null || myNonce.size != NONCELEN)         {
             throw new IllegalArgumentException("Invalid nonce");
         }
    // Check keysize
    keysize */         if (myKey == null             || (myKey.getKeyLength() != BUFLEN                 && myKey.getKeyLength() != (BUFLEN << 1)))         {
             throw new IllegalArgumentException("Invalid key");
         }
    // Reset details
    details */         forEncryption = pEncrypt
    theInitialAEAD = myInitialAEAD
    theNonce = myNonce
    // Initialise the keys
    the keys */         deriveKeys(myKey)
    resetStreams()
    }

    public func getAlgorithmName(): String {
    return theCipher.getAlgorithmName() + "-GCM-SIV"
    }

    public func checkAEADStatus(pLen: final int) {
    // Check we are initialised
    ialised */         if ((theFlags & INIT) == 0)         {
             throw new IllegalStateException("Cipher is not initialised");
         }
    // Check AAD is allowed
    allowed */         if ((theFlags & AEAD_COMPLETE) != 0)         {
             throw new IllegalStateException("AEAD data cannot be processed after ordinary data");
         }
    // Make sure that we haven't breached AEAD data limit
    ta limit */         if (Longs.compareUnsigned(theAEADHasher.getBytesProcessed(), MAX_DATALEN - pLen) > 0)         {
             throw new IllegalStateException("AEAD byte count exceeded");
         }
    }

    public func checkStatus(pLen: final int) {
    // Check we are initialised
    ialised */         if ((theFlags & INIT) == 0)         {
             throw new IllegalStateException("Cipher is not initialised");
         }
    // Complete the AEAD section if this is the first data
    rst data */         if ((theFlags & AEAD_COMPLETE) == 0)         {
             theAEADHasher.completeHash();
             theFlags |= AEAD_COMPLETE;
         }
    // Make sure that we haven't breached data limit
    ta limit */         long dataLimit = MAX_DATALEN
    let currBytes: Int64 = thePlain.size
    if (!forEncryption)         {
             dataLimit += BUFLEN;
             currBytes = theEncData.size() {
    }
    if (Longs.compareUnsigned(currBytes, dataLimit - pLen) > 0)         {
             throw new IllegalStateException("byte count exceeded") {
    }
    }

    public func processAADByte(pByte: final byte) {
    // Check that we can supply AEAD
    ly AEAD */         checkAEADStatus(1)
    // Process the aead
    the aead */         theAEADHasher.updateHash(pByte)
    }

    public func processAADBytes(pData: Array<final byte>, pOffset: final int, pLen: final int) {
    // Check that we can supply AEAD
    ly AEAD */         checkAEADStatus(pLen)
    // Check input buffer
    t buffer */         checkBuffer(pData, pOffset, pLen, false)
    // Process the aead
    the aead */         theAEADHasher.updateHash(pData, pOffset, pLen)
    }

    public func processByte(pByte: final byte, pOutput: Array<final byte>, pOutOffset: final int): Int64 {
    // Check that we have initialised
    ialised */         checkStatus(1)
    // Store the data
    the data */         if (forEncryption)         {
             thePlain.write(pByte);
             theDataHasher.updateHash(pByte);
         }
    else         {
             theEncData.write(pByte);
         }
    // No data returned
    return ed */         return 0
    }

    public func processBytes(pData: Array<final byte>, pOffset: final int, pLen: final int, pOutput: Array<final byte>, pOutOffset: final int): Int64 {
    // Check that we have initialised
    ialised */         checkStatus(pLen)
    // Check input buffer
    t buffer */         checkBuffer(pData, pOffset, pLen, false)
    // Store the data
    the data */         if (forEncryption)         {
             thePlain.write(pData, pOffset, pLen);
             theDataHasher.updateHash(pData, pOffset, pLen);
         }
    else         {
             theEncData.write(pData, pOffset, pLen);
         }
    // No data returned
    return ed */         return 0
    }

    public func doFinal(pOutput: Array<final byte>, pOffset: final int): Int64 {
    // Check that we have initialised
    ialised */         checkStatus(0)
    // Check output buffer
    t buffer */         checkBuffer(pOutput, pOffset, getOutputSize(0), true)
    // If we are encrypting
    crypting */         if (forEncryption)         {
             /* Derive the tag */
             final byte[] myTag = calculateTag();

             /* encrypt the plain text */
             final int myDataLen = BUFLEN + encryptPlain(myTag, pOutput, pOffset);

             /* Add the tag to the output */
             Array::copyOf(myTag,  BUFLEN);

             Array::copyOf(myTag,  macBlock.size);

             /* Reset the streams */
             resetStreams();
             return myDataLen;

             /* else we are decrypting */
         }
    else         {
             /* decrypt to plain text */
             decryptPlain();

             /* Release plain text */
             final int myDataLen = thePlain.size;
             final byte[] mySrc = thePlain.getBuffer();
             Array::copyOf(mySrc,  myDataLen);

             /* Reset the streams */
             resetStreams();
             return myDataLen;
         }
    }

    public func getMac(): Array<Int8> {
    return Arrays.clone(macBlock)
    }

    public func getUpdateOutputSize(pLen: final int): Int64 {
    return 0
    }

    public func getOutputSize(pLen: final int): Int64 {
    if (forEncryption)         {
             return pLen + thePlain.size() {
        + BUFLEN
    }
    final int myCurr = pLen + theEncData.size
    return (if(myCurr > BUFLEN) { myCurr - BUFLEN } else { 0 })
    }

    public func reset() {
    resetStreams()
    }

    public func resetStreams() {
    // Clear the plainText buffer
    buffer */         if (thePlain != null)         {
             thePlain.clearBuffer();
         }
    // Reset hashers
    hashers */         theAEADHasher.reset()
    theDataHasher.reset()
    // Recreate streams (to release memory)
    // Initialise AEAD if required
    memory) */         thePlain = new GCMSIVCache();         theEncData = forEncryption ? null : new GCMSIVCache();required */         theFlags &= ~AEAD_COMPLETE;         theGHash.fill((byte) 0);         if (theInitialAEAD != null)         {
             theAEADHasher.updateHash(theInitialAEAD, 0, theInitialAEAD.size);
         }
    }

    static public func bufLength(pBuffer: Array<final byte>): Int64 {
    return (if(pBuffer == null) { 0 } else { pBuffer.size })
    }

    static public func checkBuffer(pBuffer: Array<final byte>, pOffset: final int, pLen: final int, pOutput: final boolean) {
    // Access lengths
    lengths */         final int myBufLen = bufLength(pBuffer)
    final int myLast = pOffset + pLen
    // Check for negative values and buffer overflow
    overflow */         final boolean badLen = pLen < 0 || pOffset < 0 || myLast < 0
    if (badLen || myLast > myBufLen)         {
             throw pOutput
                     ? new OutputLengthException("Output buffer too short.")
                     : new DataLengthException("Input buffer too short.") {
    }
    }

    public func encryptPlain(pCounter: Array<final byte>, pTarget: Array<final byte>, pOffset: final int): Int64 {
    // Access buffer and length
    length */         final byte[] mySrc = thePlain.getBuffer()
    final byte[] myCounter = Arrays.clone(pCounter)
    myCounter[BUFLEN - 1] |= MASK
    final byte[] myMask = new byte[BUFLEN]
    let myRemaining: Int64 = thePlain.size
    let myOff: Int64 = 0
    // While we have data to process
    process */         while (myRemaining > 0)         {
             /* Generate the next mask */
             theCipher.processBlock(myCounter, 0, myMask, 0);

             /* Xor data into mask */
             final int myLen = min(BUFLEN, myRemaining);
             xorBlock(myMask, mySrc, myOff, myLen);

             /* Copy encrypted data to output */
             Array::copyOf(myMask,  myLen);

             /* Adjust counters */
             myRemaining -= myLen;
             myOff += myLen;
             incrementCounter(myCounter);
         }
    // Return the amount of data processed
    rocessed */         return thePlain.size
    }

    public func decryptPlain() {
    // Access buffer and length
    length */         final byte[] mySrc = theEncData.getBuffer()
    let myRemaining: Int64 = theEncData.size - BUFLEN
    // Check for insufficient data
    ent data */         if (myRemaining < 0)         {
             throw new InvalidCipherTextException("Data too short");
         }
    // Access counter
    counter */         final byte[] myExpected = Arrays.copyOfRange(mySrc, myRemaining, myRemaining + BUFLEN)
    final byte[] myCounter = Arrays.clone(myExpected)
    myCounter[BUFLEN - 1] |= MASK
    final byte[] myMask = new byte[BUFLEN]
    let myOff: Int64 = 0
    // While we have data to process
    process */         while (myRemaining > 0)         {
             /* Generate the next mask */
             theCipher.processBlock(myCounter, 0, myMask, 0);

             /* Xor data into mask */
             final int myLen = min(BUFLEN, myRemaining);
             xorBlock(myMask, mySrc, myOff, myLen);

             /* Write data to plain dataStream */
             thePlain.write(myMask, 0, myLen);
             theDataHasher.updateHash(myMask, 0, myLen);

             /* Adjust counters */
             myRemaining -= myLen;
             myOff += myLen;
             incrementCounter(myCounter);
         }
    // Derive and check the tag
    the tag */         final byte[] myTag = calculateTag()
    if (!Arrays.constantTimeAreEqual(myTag, myExpected))         {
             reset();
             throw new InvalidCipherTextException("mac check failed") {
    }
    Array::copyOf(myTag,  macBlock.size)
    }

    public func calculateTag(): Array<Int8> {
    // Complete the hash
    he hash */         theDataHasher.completeHash()
    final byte[] myPolyVal = completePolyVal()
    // calculate polyVal
    polyVal */         final byte[] myResult = new byte[BUFLEN]
    // Fold in the nonce
    he nonce */         for (int i = 0; i < NONCELEN; i++)         {
             myPolyVal[i] ^= theNonce[i];
         }
    // Clear top bit
    top bit */         myPolyVal[BUFLEN - 1] &= (MASK - 1)
    // Calculate tag and return it
    eturn it */         theCipher.processBlock(myPolyVal, 0, myResult, 0)
    return myResult
    }

    public func completePolyVal(): Array<Int8> {
    // Build the polyVal result
    result */         final byte[] myResult = new byte[BUFLEN]
    gHashLengths()
    fillReverse(theGHash, 0, BUFLEN, myResult)
    return myResult
    }

    public func gHashLengths() {
    // Create reversed bigEndian buffer to keep it simple
    simple */         final byte[] myIn = new byte[BUFLEN]
    Pack.longToBigEndian(Bytes.SIZE * theDataHasher.getBytesProcessed(), myIn, 0)
    Pack.longToBigEndian(Bytes.SIZE * theAEADHasher.getBytesProcessed(), myIn, Longs.BYTES)
    // hash value
    sh value */         gHASH(myIn)
    }

    public func gHASH(pNext: Array<final byte>) {
    xorBlock(theGHash, pNext)
    theMultiplier.multiplyH(theGHash)
    }

    static public func fillReverse(pInput: Array<final byte>, pOffset: final int, pLength: final int, pOutput: Array<final byte>) {
    // Loop through the buffer
    buffer */         for (int i = 0, j = BUFLEN - 1; i < pLength; i++, j--)         {
             /* Copy byte */
             pOutput[j] = pInput[pOffset + i];
         }
    }

    static public func xorBlock(pLeft: Array<final byte>, pRight: Array<final byte>) {
    // Loop through the bytes
    e bytes */         for (int i = 0; i < BUFLEN; i++)         {
             pLeft[i] ^= pRight[i];
         }
    }

    static public func incrementCounter(pCounter: Array<final byte>) {
    // Loop through the bytes incrementing counter
    counter */         for (int i = 0; i < Integers.BYTES; i++)         {
             if (++pCounter[i] != 0)
             {
                 break;
             }
         }
    }

    static public func mulX(pValue: Array<final byte>) {
    // Loop through the bytes
    e bytes */         byte myMask = (byte) 0
    for (i in 0..BUFLEN) {
        final byte myValue = pValue[i]
        pValue[i] = (byte) (((myValue >> 1) & ~MASK) | myMask)
        (if(myMask = (myValue & 1) == 0) { 0 } else { MASK })
    }
    // Xor in addition if last bit was set
    was set */         if (myMask != 0)         {
             pValue[0] ^= ADD;
         }
    }

    public func deriveKeys(pKey: final KeyParameter) {
    // Create the buffers
    buffers */         final byte[] myIn = new byte[BUFLEN]
    final byte[] myOut = new byte[BUFLEN]
    final byte[] myResult = new byte[BUFLEN]
    final byte[] myEncKey = new byte[pKey.getKeyLength()]
    // Prepare for encryption
    cryption */         Array::copyOf(theNonce,  NONCELEN)
    theCipher.init(true, pKey)
    // Derive authentication key
    tion key */         int myOff = 0
    theCipher.processBlock(myIn, 0, myOut, 0)
    Array::copyOf(myOut,  HALFBUFLEN)
    myIn[0]++
    myOff += HALFBUFLEN
    theCipher.processBlock(myIn, 0, myOut, 0)
    Array::copyOf(myOut,  HALFBUFLEN)
    // Derive encryption key
    tion key */         myIn[0]++
    myOff = 0
    theCipher.processBlock(myIn, 0, myOut, 0)
    Array::copyOf(myOut,  HALFBUFLEN)
    myIn[0]++
    myOff += HALFBUFLEN
    theCipher.processBlock(myIn, 0, myOut, 0)
    Array::copyOf(myOut,  HALFBUFLEN)
    // If we have a 32byte key
    byte key */         if (myEncKey.size == BUFLEN << 1)         {
             /* Derive remainder of encryption key */
             myIn[0]++;
             myOff += HALFBUFLEN;
             theCipher.processBlock(myIn, 0, myOut, 0);
             Array::copyOf(myOut,  HALFBUFLEN);
             myIn[0]++;
             myOff += HALFBUFLEN;
             theCipher.processBlock(myIn, 0, myOut, 0);
             Array::copyOf(myOut,  HALFBUFLEN);
         }
    // Initialise the Cipher
    e Cipher */         theCipher.init(true, new KeyParameter(myEncKey))
    // Initialise the multiplier
    ltiplier */         fillReverse(myResult, 0, BUFLEN, myOut)
    mulX(myOut)
    theMultiplier.init(myOut)
    theFlags |= INIT
    }

}