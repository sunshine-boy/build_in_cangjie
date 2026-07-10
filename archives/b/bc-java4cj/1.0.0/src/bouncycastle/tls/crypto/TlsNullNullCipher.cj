// TlsNullNullCipher.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.TlsNullNullCipher
// 模块: bouncycastle::tls::crypto

use bouncycastle::tls::AlertDescription
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::TlsFatalAlert
use std::io

class TlsNullNullCipher {

    public func getCiphertextDecodeLimit(plaintextLimit: Int64): Int64 {
    return plaintextLimit
    }

    public func getCiphertextEncodeLimit(plaintextLimit: Int64): Int64 {
    return plaintextLimit
    }

    public func getPlaintextDecodeLimit(ciphertextLimit: Int64): Int64 {
    return ciphertextLimit
    }

    public func getPlaintextEncodeLimit(ciphertextLimit: Int64): Int64 {
    return ciphertextLimit
    }

    public func encodePlaintext(seqNo: Int64, contentType: Int16, recordVersion: ProtocolVersion, headerAllocation: Int64, plaintext: Array<Int8>, offset: Int64, len: Int64): TlsEncodeResult {
    let result: Array<Int8> = Array<Int8>(headerAllocation + len)
    Array::copyOf(plaintext,  len)
    return TlsEncodeResult(result, 0, result.size, contentType)
    }

    public func decodeCiphertext(seqNo: Int64, recordType: Int16, recordVersion: ProtocolVersion, ciphertext: Array<Int8>, offset: Int64, len: Int64): TlsDecodeResult {
    return TlsDecodeResult(ciphertext, offset, len, recordType)
    }

    public func rekeyDecoder() {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func rekeyEncoder() {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func usesOpaqueRecordTypeDecode(): Bool {
    return false
    }

    public func usesOpaqueRecordTypeEncode(): Bool {
    return false
    }

}