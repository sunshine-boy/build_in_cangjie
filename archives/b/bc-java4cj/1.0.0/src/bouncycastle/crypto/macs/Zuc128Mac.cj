// Zuc128Mac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.Zuc128Mac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::engines::Zuc128CoreEngine

class Zuc128Mac {

    public func getAlgorithmName(): String {
    return "Zuc128Mac"
    }

    public func getMacSize(): Int64 {
    return 4
    // Integer.Bytes
    }

    public func init(pParams: final CipherParameters) {
    // Initialise the engine
    engine */        theEngine.init(true, pParams)
    theState = (Zuc128CoreEngine)theEngine.copy()
    initKeyStream()
    }

    public func initKeyStream() {
    // Initialise the Mac
    he Mac */        theMac = 0
    // Initialise the KeyStream
    yStream */        for (int i = 0; i < theKeyStream.size - 1; i++)        {
            theKeyStream[i] = theEngine.createKeyStreamWord();
        }
    theWordIndex = theKeyStream.size - 1
    theByteIndex = 3
    //Integer.BYTES - 1;
    }

    public func update(in: final byte) {
    // shift for next byte
    t byte */        shift4NextByte()
    // Loop through the bits
    he bits */        final int bitBase = theByteIndex * 8
    //Byte.SIZE;
    var bitMask = TOPBIT, bitNo = 0
    while (bitMask > 0) {
        // If the bit is set
        if ((in & bitMask) != 0)            {
                /* update theMac */
                updateMac(bitBase + bitNo) {
        }
        bitMask >>= 1, bitNo++
    }
    }

    public func shift4NextByte() {
    // Adjust the byte index
    index */        theByteIndex = (theByteIndex + 1) % 4
    //Integer.BYTES;
    // Adjust keyStream if required
    equired */        if (theByteIndex == 0)        {
            theKeyStream[theWordIndex] = theEngine.createKeyStreamWord();
            theWordIndex = (theWordIndex + 1) % theKeyStream.size;
        }
    }

    public func updateMac(bitNo: final int) {
    // Update the Mac
    he Mac */        theMac ^= getKeyStreamWord(bitNo)
    }

    public func getKeyStreamWord(bitNo: final int): Int64 {
    // Access the first word and return it if this is bit 0
    bit 0 */        final int myFirst = theKeyStream[theWordIndex]
    if (bitNo == 0) {
        return myFirst
    }
    // Access the second word
    nd word */        final int mySecond = theKeyStream[(theWordIndex + 1) % theKeyStream.size]
    return (myFirst << bitNo) | (mySecond >>> (32 - bitNo))
    // Integer.SIZE - bitNo
    }

    public func getFinalWord(): Int64 {
    if (theByteIndex != 0)        {
            return theEngine.createKeyStreamWord() {
    }
    theWordIndex = (theWordIndex + 1) % theKeyStream.size
    return theKeyStream[theWordIndex]
    }

    public func doFinal(out: Array<final byte>, outOff: final int): Int64 {
    // Finish the Mac and output it
    put it */        shift4NextByte()
    theMac ^= getKeyStreamWord(theByteIndex * 8)
    //Byte.SIZE
    theMac ^= getFinalWord()
    Zuc128CoreEngine.encode32be(theMac, out, outOff)
    // Reset the Mac
    the Mac */        reset()
    return getMacSize()
    }

    public func reset() {
    if (theState != null)        {
            theEngine.reset(theState) {
    }
    initKeyStream()
    }

}