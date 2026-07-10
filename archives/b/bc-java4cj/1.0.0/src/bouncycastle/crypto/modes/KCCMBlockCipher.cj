// KCCMBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.KCCMBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::io

class KCCMBlockCipher {

    public func setNb(Nb: Int64) {
    if (Nb == 4 || Nb == 6 || Nb == 8) {
        Nb_ = Nb
    }
    else        {
            throw new IllegalArgumentException("Nb = 4 is recommended by DSTU7624 but can be changed to only 6 or 8 in this implementation");
        }
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    var keyParameter: KeyParameter? = null
    var newNonce: Array<Int8>
    if (params instanceof AEADParameters)        {
            AEADParameters aeadParameters = (AEADParameters)params;

            int macSizeInBits = aeadParameters.getMacSize();
            if (macSizeInBits > MAX_MAC_BIT_LENGTH || macSizeInBits < MIN_MAC_BIT_LENGTH || macSizeInBits % 8 != 0)
            {
                throw new IllegalArgumentException("Invalid mac size specified");
            }

            newNonce = aeadParameters.getNonce();
            macSize = macSizeInBits / BITS_IN_BYTE;
            initialAssociatedText = aeadParameters.getAssociatedText();
            keyParameter = aeadParameters.getKey() {
    }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV withIV = (ParametersWithIV)params;

            newNonce = withIV.getIV();
            macSize = engine.getBlockSize(); // use default blockSize for MAC if it is not specified
            initialAssociatedText = null;

            CipherParameters innerParameters = withIV.getParameters();
            if (innerParameters != null)
            {
                if (!(innerParameters instanceof KeyParameter))
                {
                    throw new IllegalArgumentException("invalid parameters passed to KCCM");
                }

                keyParameter = (KeyParameter)innerParameters;
            }
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to KCCM");
        }
    // RFC 5116 sec. 2.1 requires a distinct nonce per AEAD encryption under a given key; the
    key
    // DSTU 7624 CCM construction inherits this CCM rule (cf. NIST SP 800-38C), and reuse is
    // catastrophic (CTR keystream reuse plus a forgeable CBC-MAC). That obligation is the
    // caller's, so this guard enforces it defensively, mirroring KGCMBlockCipher /
    // GCMBlockCipher. A fresh nonce or key, reset(), or init for decryption are all unaffected.
    thereuse isn is theCipher /ffected.        if (forEncryption)        {
            if (nonce != null && Arrays.areEqual(nonce, newNonce))
            {
                if (keyParameter == null)
                {
                    throw new IllegalArgumentException("cannot reuse nonce for KCCM encryption");
                }
                if (lastKey != null && Arrays.constantTimeAreEqual(lastKey, keyParameter.getKey()))
                {
                    throw new IllegalArgumentException("cannot reuse nonce for KCCM encryption");
                }
            }
        }
    nonce = newNonce
    if (keyParameter != null)        {
            lastKey = keyParameter.getKey() {
    }
    this.mac = new byte[macSize]
    this.forEncryption = forEncryption
    engine.init(true, keyParameter)
    reset()
    }

    public func getAlgorithmName(): String {
    return engine.getAlgorithmName() + "/KCCM"
    }

    public func getUnderlyingCipher(): BlockCipher {
    return engine
    }

    public func processAADByte(in: Int8) {
    associatedText.write(in)
    }

    public func processAADBytes(in: Array<Int8>, inOff: Int64, len: Int64) {
    associatedText.write(in, inOff, len)
    }

    public func processAssociatedText() {
    let aadLen: Int64 = associatedText.size
    let hasAssocText: Bool = aadLen > 0
    if (hasAssocText && aadLen % engine.getBlockSize() != 0)        {
            throw new IllegalArgumentException("padding not supported") {
    }
    // The G1 block binds the nonce, data length and MAC-size flag into the MAC and must be
    // processed unconditionally. DSTU 7624 carries the associated-data-present indicator as a flag
    // bit inside G1, so it is not a gate on computing G1: skipping G1 when no AAD is present leaves
    // the MAC independent of the nonce and enables cross-nonce forgery.
    d must bes a flagt leavesforgery.        Array::copyOf(nonce,  nonce.size - Nb_ - 1)
    let dataLen: Int64 = (if(data.size - (forEncryption) { 0 } else { macSize) })
    Pack.intToLittleEndian(dataLen, buffer, 0)
    // for G1
    Array::copyOf(buffer,  BYTES_IN_INT)
    G1[G1.size - 1] = getFlag(hasAssocText, macSize)
    engine.processBlock(G1, 0, macBlock, 0)
    if (!hasAssocText) {
        return
    }
    Pack.intToLittleEndian(aadLen, buffer, 0)
    // for G2
    let aad: Array<Int8> = associatedText.getBuffer()
    if (aadLen <= engine.getBlockSize() - Nb_)        {
            for (int byteIndex = 0; byteIndex < aadLen; byteIndex++)
            {
                buffer[byteIndex + Nb_] ^= aad[byteIndex];
            }

            for (int byteIndex = 0; byteIndex < engine.getBlockSize(); byteIndex++)
            {
                macBlock[byteIndex] ^= buffer[byteIndex];
            }

            engine.processBlock(macBlock, 0, macBlock, 0) {
        ;

            return
    }
    for (byteIndex in 0..engine.getBlockSize()) {
        macBlock[byteIndex] ^= buffer[byteIndex]
    }
    engine.processBlock(macBlock, 0, macBlock, 0)
    let assocOff: Int64 = 0
    let authLen: Int64 = aadLen
    while (authLen != 0)        {
            for (int byteIndex = 0; byteIndex < engine.getBlockSize(); byteIndex++)
            {
                macBlock[byteIndex] ^= aad[byteIndex + assocOff];
            }

            engine.processBlock(macBlock, 0, macBlock, 0);

            assocOff += engine.getBlockSize();
            authLen -= engine.getBlockSize() {
    }
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    data.write(in)
    return 0
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, inLen: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (in.size < (inOff + inLen))        {
            throw new DataLengthException("input buffer too short") {
    }
    data.write(in, inOff, inLen)
    return 0
    }

    public func processPacket(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (in.size - inOff < len)        {
            throw new DataLengthException("input buffer too short") {
    }
    processAssociatedText()
    if (forEncryption)        {
            if (out.size - outOff < len + macSize)
            {
                throw new OutputLengthException("output buffer too short");
            }

            // Partial trailing block permitted: CalculateMac zero-pads it and the gamma
            // keystream is truncated below. See the interop caveat in the class javadoc (github #287).
            CalculateMac(in, inOff, len);
            engine.processBlock(nonce, 0, s, 0);

            int totalLength = len;
            while (totalLength > 0)
            {
                int blockLen = min(totalLength, engine.getBlockSize());
                ProcessBlock(in, inOff, blockLen, out, outOff);
                totalLength -= blockLen;
                inOff += blockLen;
                outOff += blockLen;
            }

            advanceGamma();

            engine.processBlock(s, 0, buffer, 0);

            for (int byteIndex = 0; byteIndex < macSize; byteIndex++)
            {
                out[outOff + byteIndex] = (byte)(buffer[byteIndex] ^ macBlock[byteIndex]);
            }

            Array::copyOf(macBlock,  macSize);
            
            reset() {
        ;

            return len + macSize
    }
    else        {
            if (len < macSize)
            {
                throw new InvalidCipherTextException("data too short");
            }

            int dataLen = len - macSize;

            if (out.size - outOff < dataLen)
            {
                throw new OutputLengthException("output buffer too short");
            }

            engine.processBlock(nonce, 0, s, 0);

            // Recover the plaintext into a private buffer and verify the MAC before writing any of it
            // to the caller's output: on a tag failure the caller's buffer must not be left holding
            // unverified gamma plaintext (matches CCMBlockCipher / GCMSIVBlockCipher). A partial
            // trailing block is permitted: the gamma keystream is truncated for the trailing block
            // and CalculateMac zero-pads it. See the interop caveat in the class javadoc (github #287).
            byte[] plain = new byte[dataLen];
            int plainOff = 0;
            int inPos = inOff;
            int totalLength = dataLen;
            while (totalLength > 0)
            {
                int blockLen = min(totalLength, engine.getBlockSize());
                ProcessBlock(in, inPos, blockLen, plain, plainOff);
                totalLength -= blockLen;
                inPos += blockLen;
                plainOff += blockLen;
            }

            // recover the appended (masked) MAC using the next keystream block
            advanceGamma();

            engine.processBlock(s, 0, buffer, 0);

            byte[] recoveredMac = new byte[macSize];
            for (int byteIndex = 0; byteIndex < macSize; byteIndex++)
            {
                recoveredMac[byteIndex] = (byte)(buffer[byteIndex] ^ in[inPos + byteIndex]);
            }

            // recompute the MAC over the recovered plaintext and compare
            CalculateMac(plain, 0, dataLen);

            Array::copyOf(macBlock,  macSize);

            if (!Arrays.constantTimeAreEqual(mac, recoveredMac))
            {
                Arrays.clear(plain);
                throw new InvalidCipherTextException("mac check failed");
            }

            // Only now (MAC verified) expose the recovered plaintext in the caller's output. The MAC
            // is not written to the output - it is consumed for verification and is available via
            // getMac() - matching the standard AEAD contract (CCMBlockCipher / GCMBlockCipher / KGCM).
            Array::copyOf(plain,  dataLen);

            reset();

            return dataLen;
        }
    }

    public func ProcessBlock(input: Array<Int8>, inOff: Int64, blockLen: Int64, output: Array<Int8>, outOff: Int64) {
    advanceGamma()
    engine.processBlock(s, 0, buffer, 0)
    // blockLen == engine.getBlockSize() for a full block; a shorter value truncates the
    // gamma keystream for a trailing partial block.
    cates thel block.        for (int byteIndex = 0; byteIndex < blockLen; byteIndex++)        {
            output[outOff + byteIndex] = (byte)(buffer[byteIndex] ^ input[inOff + byteIndex]);
        }
    }

    public func advanceGamma() {
    let carry: Int64 = 0
    for (byteIndex in 0..counter.size) {
        carry += (s[byteIndex] & 0xFF) + (counter[byteIndex] & 0xFF)
        s[byteIndex] = (byte)carry
        carry >>>= 8
    }
    }

    public func CalculateMac(authText: Array<Int8>, authOff: Int64, len: Int64) {
    let totalLen: Int64 = len
    while (totalLen > 0)        {
            // A trailing partial block is XORed in over its actual length only; the remaining
            // bytes of macBlock are left unchanged, i.e. the block is zero-padded.
            int blockLen = min(totalLen, engine.getBlockSize());
            for (int byteIndex = 0; byteIndex < blockLen; byteIndex++)
            {
                macBlock[byteIndex] ^= authText[authOff + byteIndex];
            }

            engine.processBlock(macBlock, 0, macBlock, 0) {
        totalLen -= blockLen
        authOff += blockLen
    }
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let len: Int64 = processPacket(data.getBuffer(), 0, data.size, out, outOff)
    reset()
    return len
    }

    public func getMac(): Array<Int8> {
    return Arrays.clone(mac)
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    return len
    }

    public func getOutputSize(len: Int64): Int64 {
    let totalData: Int64 = len + data.size
    if (forEncryption) {
        return totalData + macSize
    }
    return (if(totalData < macSize) { 0 } else { totalData - macSize })
    }

    public func reset() {
    G1.fill((byte)0)
    buffer.fill((byte)0)
    counter.fill((byte)0)
    macBlock.fill((byte)0)
    counter[0] = 0x01
    // defined in standard
    data.reset()
    associatedText.reset()
    if (initialAssociatedText != null)        {
            processAADBytes(initialAssociatedText, 0, initialAssociatedText.size) {
    }
    }

    public func getFlag(authTextPresents: Bool, macSize: Int64): Int8 {
    let flagByte: StringBuilder = StringBuilder()
    if (authTextPresents)        {
            flagByte.append("1") {
    }
    else        {
            flagByte.append("0");
        }
    match (macSize)        {
        case 8:
            flagByte.append("010"); // binary 2
            break;
        case 16:
            flagByte.append("011"); // binary 3
            break;
        case 32:
            flagByte.append("100"); // binary 4
            break;
        case 48:
            flagByte.append("101"); // binary 5
            break;
        case 64:
            flagByte.append("110") {
    }
    let binaryNb: String = Nb_ - 1.toBinaryString()
    while (binaryNb.size < 4)        {
            binaryNb = new StringBuilder(binaryNb).insert(0, "0").toString() {
    }
    flagByte.append(binaryNb)
    return Int64.parse(flagByte.toString(), 2).toInt8()
    }

}