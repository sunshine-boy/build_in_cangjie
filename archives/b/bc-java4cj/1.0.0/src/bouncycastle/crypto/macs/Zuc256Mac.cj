// Zuc256Mac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.Zuc256Mac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::engines::Zuc256CoreEngine

class Zuc256Mac {

    public func getAlgorithmName(): String {
    return "Zuc256Mac-" + theMacLength
    }

    public func getMacSize(): Int64 {
    return theMacLength / 8
    //Byte.SIZE
    }

    public func init(pParams: final CipherParameters) {
    // Initialise the engine
    engine */        theEngine.init(true, pParams)
    theState = (Zuc256CoreEngine)theEngine.copy()
    initKeyStream()
    }

    public func initKeyStream() {
    // Initialise the Mac
    he Mac */        for (int i = 0; i < theMac.size; i++)        {
            theMac[i] = theEngine.createKeyStreamWord();
        }
    // Initialise the KeyStream
    yStream */        for (int i = 0; i < theKeyStream.size - 1; i++)        {
            theKeyStream[i] = theEngine.createKeyStreamWord();
        }
    theWordIndex = theKeyStream.size - 1
    theByteIndex = 4 - 1
    // Integer.SIZE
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
    //Integer.BYTES
    // Adjust keyStream if required
    equired */        if (theByteIndex == 0)        {
            theKeyStream[theWordIndex] = theEngine.createKeyStreamWord();
            theWordIndex = (theWordIndex + 1) % theKeyStream.size;
        }
    }

    public func shift4Final() {
    // Adjust the byte index
    index */        theByteIndex = (theByteIndex + 1) % 4
    //Integer.BYTES
    // No need to read another word to the keyStream
    yStream */        if (theByteIndex == 0)        {
            theWordIndex = (theWordIndex + 1) % theKeyStream.size;
        }
    }

    public func updateMac(bitNo: final int) {
    // Loop through the Mac
    he Mac */        for (int wordNo = 0; wordNo < theMac.size; wordNo++)        {
            theMac[wordNo] ^= getKeyStreamWord(wordNo, bitNo);
        }
    }

    public func getKeyStreamWord(wordNo: final int, bitNo: final int): Int64 {
    // Access the first word and return it if this is bit 0
    bit 0 */        final int myFirst = theKeyStream[(theWordIndex + wordNo) % theKeyStream.size]
    if (bitNo == 0) {
        return myFirst
    }
    // Access the second word
    nd word */        final int mySecond = theKeyStream[(theWordIndex + wordNo + 1) % theKeyStream.size]
    return (myFirst << bitNo) | (mySecond >>> (32 - bitNo))
    //Integer.SIZE - bitNo
    }

    public func doFinal(out: Array<final byte>, outOff: final int): Int64 {
    // shift for final update
    update */        shift4Final()
    // Finish the Mac and output it
    tput it */        updateMac(theByteIndex * 8)
    //Byte.SIZE)
    for (int i = 0
    i < theMac.size
    i++)        {
            Zuc256CoreEngine.encode32be(theMac[i], out, outOff + i * 4); //Integer.BYTES)
        }
    // Reset the Mac
    the Mac */        reset();        return getMacSize()
    }

    public func reset() {
    if (theState != null)        {
            theEngine.reset(theState) {
    }
    initKeyStream()
    }

}