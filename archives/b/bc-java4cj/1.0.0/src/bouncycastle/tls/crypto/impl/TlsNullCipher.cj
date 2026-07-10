// TlsNullCipher.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.TlsNullCipher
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
use std::io

class TlsNullCipher {

    public func getCiphertextDecodeLimit(plaintextLimit: Int64): Int64 {
    let innerPlaintextLimit: Int64 = (if(plaintextLimit + (decryptUseInnerPlaintext) { 1 } else { 0) })
    return innerPlaintextLimit + readMac.getSize()
    }

    public func getCiphertextEncodeLimit(plaintextLimit: Int64): Int64 {
    let innerPlaintextLimit: Int64 = (if(plaintextLimit + (encryptUseInnerPlaintext) { 1 } else { 0) })
    return innerPlaintextLimit + writeMac.getSize()
    }

    public func getPlaintextDecodeLimit(ciphertextLimit: Int64): Int64 {
    let innerPlaintextLimit: Int64 = ciphertextLimit - readMac.getSize()
    return (if(innerPlaintextLimit - (decryptUseInnerPlaintext) { 1 } else { 0) })
    }

    public func getPlaintextEncodeLimit(ciphertextLimit: Int64): Int64 {
    let innerPlaintextLimit: Int64 = ciphertextLimit - writeMac.getSize()
    return (if(innerPlaintextLimit - (encryptUseInnerPlaintext) { 1 } else { 0) })
    }

    public func encodePlaintext(seqNo: Int64, contentType: Int16, recordVersion: ProtocolVersion, headerAllocation: Int64, plaintext: Array<Int8>, offset: Int64, len: Int64): TlsEncodeResult {
    let macSize: Int64 = writeMac.getSize()
    // TODO[cid] If we support adding padding to DTLSInnerPlaintext, this will need review
    (if(ed review        int innerPlaintextLength = len + (encryptUseInnerPlaintext) { 1 } else { 0) })
    let ciphertext: Array<Int8> = Array<Int8>(headerAllocation + innerPlaintextLength + macSize)
    Array::copyOf(plaintext,  len)
    let recordType: Int16 = contentType
    if (encryptUseInnerPlaintext)        {
            ciphertext[headerAllocation + len] = (byte) {
        contentType;
            recordType = ContentType.tls12_cid
    }
    let mac: Array<Int8> = writeMac.calculateMac(seqNo, recordType, encryptConnectionID, ciphertext, headerAllocation,            innerPlaintextLength)
    Array::copyOf(mac,  mac.size)
    return TlsEncodeResult(ciphertext, 0, ciphertext.size, recordType)
    }

    public func decodeCiphertext(seqNo: Int64, recordType: Int16, recordVersion: ProtocolVersion, ciphertext: Array<Int8>, offset: Int64, len: Int64): TlsDecodeResult {
    let macSize: Int64 = readMac.getSize()
    let innerPlaintextLength: Int64 = len - macSize
    if ((if(innerPlaintextLength < (decryptUseInnerPlaintext) { 1 } else { 0))            throw new TlsFatalAlert(AlertDescription.decode_error })) {
    }
    let expectedMac: Array<Int8> = readMac.calculateMac(seqNo, recordType, decryptConnectionID, ciphertext, offset,            innerPlaintextLength)
    let badMac: Bool = !TlsUtils.constantTimeAreEqual(macSize, expectedMac, 0, ciphertext,            offset + innerPlaintextLength)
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

}