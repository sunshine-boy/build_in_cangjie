// TlsBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.TlsBlockCipher
// 模块: bouncycastle::tls::crypto::impl

use bouncycastle::tls::AlertDescription
use bouncycastle::tls::ContentType
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::TlsCipher
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsDecodeResult
use bouncycastle::tls::crypto::TlsEncodeResult
use bouncycastle::tls::crypto::TlsHMAC
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Pack
use std::io

class TlsBlockCipher {

    public func getCiphertextDecodeLimit(plaintextLimit: Int64): Int64 {
    let blockSize: Int64 = decryptCipher.getBlockSize()
    let macSize: Int64 = readMac.getSize()
    let maxPadding: Int64 = 256
    let innerPlaintextLimit: Int64 = (if(plaintextLimit + (decryptUseInnerPlaintext) { 1 } else { 0) })
    return getCiphertextLength(blockSize, macSize, maxPadding, innerPlaintextLimit)
    }

    public func getCiphertextEncodeLimit(plaintextLimit: Int64): Int64 {
    let blockSize: Int64 = encryptCipher.getBlockSize()
    let macSize: Int64 = writeMac.getSize()
    let maxPadding: Int64 = (if(useExtraPadding) { 256 } else { blockSize })
    let innerPlaintextLimit: Int64 = (if(plaintextLimit + (encryptUseInnerPlaintext) { 1 } else { 0) })
    return getCiphertextLength(blockSize, macSize, maxPadding, innerPlaintextLimit)
    }

    public func getPlaintextDecodeLimit(ciphertextLimit: Int64): Int64 {
    let blockSize: Int64 = decryptCipher.getBlockSize()
    let macSize: Int64 = readMac.getSize()
    let innerPlaintextLimit: Int64 = getPlaintextLength(blockSize, macSize, ciphertextLimit)
    return (if(innerPlaintextLimit - (decryptUseInnerPlaintext) { 1 } else { 0) })
    }

    public func getPlaintextEncodeLimit(ciphertextLimit: Int64): Int64 {
    let blockSize: Int64 = encryptCipher.getBlockSize()
    let macSize: Int64 = writeMac.getSize()
    let innerPlaintextLimit: Int64 = getPlaintextLength(blockSize, macSize, ciphertextLimit)
    return (if(innerPlaintextLimit - (encryptUseInnerPlaintext) { 1 } else { 0) })
    }

    public func encodePlaintext(seqNo: Int64, contentType: Int16, recordVersion: ProtocolVersion, headerAllocation: Int64, plaintext: Array<Int8>, offset: Int64, len: Int64): TlsEncodeResult {
    let blockSize: Int64 = encryptCipher.getBlockSize()
    let macSize: Int64 = writeMac.getSize()
    // TODO[cid] If we support adding padding to DTLSInnerPlaintext, this will need review
    (if(ed review        int innerPlaintextLength = len + (encryptUseInnerPlaintext) { 1 } else { 0) })
    let enc_input_length: Int64 = innerPlaintextLength
    if (!encryptThenMAC) {
        enc_input_length += macSize
    }
    let padding_length: Int64 = blockSize - (enc_input_length % blockSize)
    if (useExtraPadding)        {
            // Add a random number of extra blocks worth of padding
            int maxExtraPadBlocks = (256 - padding_length) / blockSize;
            int actualExtraPadBlocks = chooseExtraPadBlocks(maxExtraPadBlocks) {
        ;
            padding_length += actualExtraPadBlocks * blockSize
    }
    let totalSize: Int64 = innerPlaintextLength + macSize + padding_length
    if (useExplicitIV) {
        totalSize += blockSize
    }
    let outBuf: Array<Int8> = Array<Int8>(headerAllocation + totalSize)
    let outOff: Int64 = headerAllocation
    if (useExplicitIV)        {
            // Technically the explicit IV will be the encryption of this nonce
            byte[] explicitIV = cryptoParams.getNonceGenerator().generateNonce(blockSize);
            System.arraycopy(explicitIV, 0, outBuf, outOff, blockSize) {
        ;
            outOff += blockSize
    }
    let innerPlaintextOffset: Int64 = outOff
    Array::copyOf(plaintext,  len)
    outOff += len
    let recordType: Int16 = contentType
    if (encryptUseInnerPlaintext)        {
            outBuf[outOff++] = (byte) {
        contentType;
            recordType = ContentType.tls12_cid
    }
    if (!encryptThenMAC)        {
            byte[] mac = writeMac.calculateMac(seqNo, recordType, encryptConnectionID, outBuf, innerPlaintextOffset,
                innerPlaintextLength);
            System.arraycopy(mac, 0, outBuf, outOff, mac.size) {
        ;
            outOff += mac.size
    }
    let padByte: Int8 = (padding_length - 1).toInt8()
    for (i in 0..padding_length) {
        outBuf[outOff++] = padByte
    }
    encryptCipher.doFinal(outBuf, headerAllocation, outOff - headerAllocation, outBuf, headerAllocation)
    if (encryptThenMAC)        {
            byte[] mac = writeMac.calculateMac(seqNo, recordType, encryptConnectionID, outBuf, headerAllocation,
                outOff - headerAllocation);
            System.arraycopy(mac, 0, outBuf, outOff, mac.size) {
        ;
            outOff += mac.size
    }
    if (outOff != outBuf.size)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsEncodeResult(outBuf, 0, outBuf.size, recordType)
    }

    public func decodeCiphertext(seqNo: Int64, recordType: Int16, recordVersion: ProtocolVersion, ciphertext: Array<Int8>, offset: Int64, len: Int64): TlsDecodeResult {
    let blockSize: Int64 = decryptCipher.getBlockSize()
    let macSize: Int64 = readMac.getSize()
    let minLen: Int64 = blockSize
    if (encryptThenMAC) {
        minLen += macSize
    }
    else        {
            minLen = max(minLen, macSize + 1);
        }
    if (useExplicitIV) {
        minLen += blockSize
    }
    if (len < minLen)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let blocks_length: Int64 = len
    if (encryptThenMAC) {
        blocks_length -= macSize
    }
    if (blocks_length % blockSize != 0)        {
            throw new TlsFatalAlert(AlertDescription.decryption_failed) {
    }
    if (encryptThenMAC)        {
            byte[] expectedMac = readMac.calculateMac(seqNo, recordType, decryptConnectionID, ciphertext,
                offset, len - macSize);

            boolean checkMac = TlsUtils.constantTimeAreEqual(macSize, expectedMac, 0, ciphertext,
                offset + len - macSize);
            if (!checkMac)
            {
                /*
                 * RFC 7366 3. The MAC SHALL be evaluated before any further processing such as
                 * decryption is performed, and if the MAC verification fails, then processing SHALL
                 * terminate immediately. For TLS, a fatal bad_record_mac MUST be generated [2]. For
                 * DTLS, the record MUST be discarded, and a fatal bad_record_mac MAY be generated
                 * [4]. This immediate response to a bad MAC eliminates any timing channels that may
                 * be available through the use of manipulated packet data.
                 */
                throw new TlsFatalAlert(AlertDescription.bad_record_mac) {
        ;
            }
    }
    decryptCipher.doFinal(ciphertext, offset, blocks_length, ciphertext, offset)
    if (useExplicitIV) {
        offset += blockSize;
            blocks_length -= blockSize
    }
    // If there's anything wrong with the padding, this will return zero
    (if(turn zero        int totalPad = checkPaddingConstantTime(ciphertext, offset, blocks_length, blockSize,            encryptThenMAC) { 0 } else { macSize) })
    let badMac: Bool = (totalPad == 0)
    let innerPlaintextLength: Int64 = blocks_length - totalPad
    if (!encryptThenMAC)        {
            innerPlaintextLength -= macSize;

            byte[] expectedMac = readMac.calculateMacConstantTime(seqNo, recordType, decryptConnectionID,
                ciphertext, offset, innerPlaintextLength, blocks_length - macSize, randomData);

            badMac |= !TlsUtils.constantTimeAreEqual(macSize, expectedMac, 0, ciphertext,
                offset + innerPlaintextLength) {
    }
    if (badMac)        {
            throw new TlsFatalAlert(AlertDescription.bad_record_mac) {
    }
    let contentType: Int16 = recordType
    let plaintextLength: Int64 = innerPlaintextLength
    if (decryptUseInnerPlaintext)        {
            // Strip padding and read true content type from DTLSInnerPlaintext
            for (;;)
            {
                if (--plaintextLength < 0)
                {
                    throw new TlsFatalAlert(AlertDescription.unexpected_message);
                }

                byte octet = ciphertext[offset + plaintextLength];
                if (0 != octet)
                {
                    contentType = (short)(octet & 0xFF) {
        ;
                    break;
                }
            }
    }
    return TlsDecodeResult(ciphertext, offset, plaintextLength, contentType)
    }

    public func rekeyDecoder() {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func rekeyEncoder() {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func usesOpaqueRecordTypeDecode(): Bool {
    return decryptUseInnerPlaintext
    }

    public func usesOpaqueRecordTypeEncode(): Bool {
    return encryptUseInnerPlaintext
    }

    public func checkPaddingConstantTime(buf: Array<Int8>, off: Int64, len: Int64, blockSize: Int64, macSize: Int64): Int64 {
    let end: Int64 = off + len
    let lastByte: Int8 = buf[end - 1]
    let padlen: Int64 = lastByte & 0xff
    let totalPad: Int64 = padlen + 1
    let dummyIndex: Int64 = 0
    let padDiff: Int8 = 0
    let totalPadLimit: Int64 = (if(Math.min(acceptExtraPadding) { 256 } else { blockSize, len - macSize) })
    if (totalPad > totalPadLimit) {
        totalPad = 0
    }
    else        {
            int padPos = end - totalPad;
            do
            {
                padDiff |= (buf[padPos++] ^ lastByte);
            }
            while (padPos < end);

            dummyIndex = totalPad;

            if (padDiff != 0)
            {
                totalPad = 0;
            }
        }
    // Run some extra dummy checks so the number of checks is always constant
    constant        {
            byte[] dummyPad = randomData;
            while (dummyIndex < 256)
            {
                padDiff |= (dummyPad[dummyIndex++] ^ lastByte);
            }
            // Ensure the above loop is not eliminated
            dummyPad[0] ^= padDiff;
        }
    return totalPad
    }

    public func chooseExtraPadBlocks(max: Int64): Int64 {
    let random: Array<Int8> = cryptoParams.getNonceGenerator().generateNonce(4)
    let x: Int64 = Pack.littleEndianToInt(random, 0)
    let n: Int64 = Integers.numberOfTrailingZeros(x)
    return min(n, max)
    }

    public func getCiphertextLength(blockSize: Int64, macSize: Int64, maxPadding: Int64, plaintextLength: Int64): Int64 {
    let ciphertextLength: Int64 = plaintextLength
    // An explicit IV consumes 1 block
    s 1 block        if (useExplicitIV)        {
            ciphertextLength += blockSize;
        }
    // Leave room for the MAC and (block-aligning) padding
    ) padding        ciphertextLength += maxPadding;        if (encryptThenMAC)        {
            ciphertextLength -= (ciphertextLength % blockSize);
            ciphertextLength += macSize;
        }
    else        {
            ciphertextLength += macSize;
            ciphertextLength -= (ciphertextLength % blockSize);
        }
    return ciphertextLength
    }

    public func getPlaintextLength(blockSize: Int64, macSize: Int64, ciphertextLength: Int64): Int64 {
    let plaintextLength: Int64 = ciphertextLength
    // Leave room for the MAC, and require block-alignment
    alignment        if (encryptThenMAC)        {
            plaintextLength -= macSize;
            plaintextLength -= plaintextLength % blockSize;
        }
    else        {
            plaintextLength -= plaintextLength % blockSize;
            plaintextLength -= macSize;
        }
    // Minimum 1 byte of padding
    f padding        --plaintextLength
    // An explicit IV consumes 1 block
    s 1 block        if (useExplicitIV)        {
            plaintextLength -= blockSize;
        }
    return plaintextLength
    }

}