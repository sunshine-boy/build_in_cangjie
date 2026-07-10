// RecordStream.cj — 自动翻译
// 源: org.bouncycastle.tls.RecordStream
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCipher
use bouncycastle::tls::crypto::TlsDecodeResult
use bouncycastle::tls::crypto::TlsEncodeResult
use bouncycastle::tls::crypto::TlsNullNullCipher
use std::io

class RecordStream {

    public func checkChangeCipherSpec(buf: Array<Int8>, off: Int64, len: Int64) {
    if (1 != len || (byte)ChangeCipherSpec.change_cipher_spec != buf[off])        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message,
                "Malformed " + ContentType.getText(ContentType.change_cipher_spec)) {
    }
    }

    public func checkRecordType(buf: Array<Int8>, off: Int64): Int16 {
    let recordType: Int16 = TlsUtils.readUint8(buf, off)
    if (null != readCipherDeferred && recordType == ContentType.application_data)        {
            this.readCipher = readCipherDeferred;
            this.readCipherDeferred = null;
            this.ciphertextLimit = readCipher.getCiphertextDecodeLimit(plaintextLimit);
            readSeqNo.reset() {
    }
    else if (readCipher.usesOpaqueRecordTypeDecode())        {
            if (ContentType.application_data != recordType)
            {
                if (ignoreChangeCipherSpec && ContentType.change_cipher_spec == recordType)
                {
                    // See RFC 8446 D.4.
                }
                else
                {
                    throw new TlsFatalAlert(AlertDescription.unexpected_message,
                        "Opaque " + ContentType.getText(recordType));
                }
            }
        }
    else        {
            switch (recordType)
            {
            case ContentType.application_data:
            {
                if (!handler.isApplicationDataReady())
                {
                    throw new TlsFatalAlert(AlertDescription.unexpected_message,
                        "Not ready for " + ContentType.getText(ContentType.application_data));
                }
                break;
            }
            case ContentType.alert:
            case ContentType.change_cipher_spec:
            case ContentType.handshake:
    //        case ContentType.heartbeat:
                break;
            default:
                throw new TlsFatalAlert(AlertDescription.unexpected_message,
                    "Unsupported " + ContentType.getText(recordType));
            }
        }
    return recordType
    }

    static public func checkLength(length: Int64, limit: Int64, alertDescription: Int16) {
    if (length > limit)        {
            throw new TlsFatalAlert(alertDescription) {
    }
    }

    public func resize(length: Int64) {
    if (buf.size < length)            {
                byte[] tmp = new byte[length];
                System.arraycopy(buf, 0, tmp, 0, pos) {
        ;
                buf = tmp
    }
    }

}