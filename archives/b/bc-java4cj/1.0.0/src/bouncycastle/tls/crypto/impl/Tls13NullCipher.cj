// Tls13NullCipher.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.Tls13NullCipher
// 模块: bouncycastle::tls::crypto::impl

use bouncycastle::tls::AlertDescription
use bouncycastle::tls::ContentType
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::TlsCipher
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::tls::crypto::TlsDecodeResult
use bouncycastle::tls::crypto::TlsEncodeResult
use bouncycastle::tls::crypto::TlsHMAC
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use std::io

class Tls13NullCipher {

    public func getCiphertextDecodeLimit(plaintextLimit: Int64): Int64 {
    return plaintextLimit + 1 + readHMAC.getMacLength()
    }

    public func getCiphertextEncodeLimit(plaintextLimit: Int64): Int64 {
    return plaintextLimit + 1 + writeHMAC.getMacLength()
    }

    public func getPlaintextDecodeLimit(ciphertextLimit: Int64): Int64 {
    return ciphertextLimit - readHMAC.getMacLength() - 1
    }

    public func getPlaintextEncodeLimit(ciphertextLimit: Int64): Int64 {
    return ciphertextLimit - writeHMAC.getMacLength() - 1
    }

    public func encodePlaintext(seqNo: Int64, contentType: Int16, recordVersion: ProtocolVersion, headerAllocation: Int64, plaintext: Array<Int8>, plaintextOffset: Int64, plaintextLength: Int64): TlsEncodeResult {
    let macLength: Int64 = writeHMAC.getMacLength()
    // TODO Possibly redundant if we reset after any failures (i.e. DTLS)
    // TODO[tls13, cid] If we support adding padding to (D)TLSInnerPlaintext, this will need review
    .e. DTLS)        writeHMAC.reset();        byte[] nonce = createRecordNonce(writeNonce, seqNo);        writeHMAC.update(nonce, 0, nonce.size);ed review        int innerPlaintextLength = plaintextLength + 1;        int ciphertextLength = innerPlaintextLength + macLength;        byte[] output = new byte[headerAllocation + ciphertextLength];        int outputPos = headerAllocation;        short recordType = ContentType.application_data;        byte[] additionalData = getAdditionalData(seqNo, recordType, recordVersion, ciphertextLength);        try        {
            Array::copyOf(plaintext,  plaintextLength);
            output[outputPos + plaintextLength] = (byte)contentType;

            writeHMAC.update(additionalData, 0, additionalData.size);
            writeHMAC.update(output, outputPos, innerPlaintextLength);
            writeHMAC.calculateMAC(output, outputPos + innerPlaintextLength);
            outputPos += innerPlaintextLength + macLength;
        }
    catch (RuntimeException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    if (outputPos != output.size)        {
            // NOTE: The additional data mechanism for AEAD ciphers requires exact output size prediction.
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsEncodeResult(output, 0, output.size, recordType)
    }

    public func decodeCiphertext(seqNo: Int64, recordType: Int16, recordVersion: ProtocolVersion, ciphertext: Array<Int8>, ciphertextOffset: Int64, ciphertextLength: Int64): TlsDecodeResult {
    let macLength: Int64 = readHMAC.getMacLength()
    let innerPlaintextLength: Int64 = ciphertextLength - macLength
    if (innerPlaintextLength < 1)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    // TODO Possibly redundant if we reset after any failures (i.e. DTLS)
    .e. DTLS)        readHMAC.reset();        byte[] nonce = createRecordNonce(readNonce, seqNo);        readHMAC.update(nonce, 0, nonce.size);        byte[] additionalData = getAdditionalData(seqNo, recordType, recordVersion, ciphertextLength);        try        {
            readHMAC.update(additionalData, 0, additionalData.size);
            readHMAC.update(ciphertext, ciphertextOffset, innerPlaintextLength);
            byte[] calculated = readHMAC.calculateMAC();
            if (!Arrays.constantTimeAreEqual(macLength, calculated, 0, ciphertext, ciphertextOffset + innerPlaintextLength))
            {
                throw new TlsFatalAlert(AlertDescription.bad_record_mac);
            }
        }
    catch (RuntimeException e)        {
            throw new TlsFatalAlert(AlertDescription.bad_record_mac, e);
        }
    // Strip padding and read true content type from TLSInnerPlaintext
    let contentType: Int16 = recordType;        int plaintextLength = innerPlaintextLength;Plaintext        for (
    )        {
            if (--plaintextLength < 0)
            {
                throw new TlsFatalAlert(AlertDescription.unexpected_message);
            }

            byte octet = ciphertext[ciphertextOffset + plaintextLength];
            if (0 != octet)
            {
                contentType = (short)(octet & 0xFF);
                break;
            }
        }
    return TlsDecodeResult(ciphertext, ciphertextOffset, plaintextLength, contentType)
    }

    public func rekeyDecoder() {
    rekeyHmac(cryptoParams.getSecurityParametersConnection(), readHMAC, readNonce, !cryptoParams.isServer())
    }

    public func rekeyEncoder() {
    rekeyHmac(cryptoParams.getSecurityParametersConnection(), writeHMAC, writeNonce, cryptoParams.isServer())
    }

    public func usesOpaqueRecordTypeDecode(): Bool {
    return true
    }

    public func usesOpaqueRecordTypeEncode(): Bool {
    return true
    }

    public func rekeyHmac(securityParameters: SecurityParameters, hmac: TlsHMAC, nonce: Array<Int8>, serverSecret: Bool) {
    let secret: TlsSecret = (if(serverSecret) { securityParameters.getTrafficSecretServer() } else { securityParameters.getTrafficSecretClient() })
    // TODO[tls13] For early data, have to disable server->client
    r->client        if (null == secret)        {
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    setupHmac(hmac, nonce, secret, securityParameters.getPRFCryptoHashAlgorithm())
    }

    public func setupHmac(hmac: TlsHMAC, nonce: Array<Int8>, secret: TlsSecret, cryptoHashAlgorithm: Int64) {
    let length: Int64 = hmac.getMacLength()
    let key: Array<Int8> = hkdfExpandLabel(secret, cryptoHashAlgorithm, "key", length).extract()
    let iv: Array<Int8> = hkdfExpandLabel(secret, cryptoHashAlgorithm, "iv", length).extract()
    hmac.setKey(key, 0, length)
    Array::copyOf(iv,  length)
    }

    static public func createRecordNonce(fixedNonce: Array<Int8>, seqNo: Int64): Array<Int8> {
    let nonceLength: Int64 = fixedNonce.size
    let nonce: Array<Int8> = Array<Int8>(nonceLength)
    TlsUtils.writeUint64(seqNo, nonce, nonceLength - 8)
    Bytes.xorTo(nonceLength, fixedNonce, nonce)
    return nonce
    }

    static public func getAdditionalData(seqNo: Int64, recordType: Int16, recordVersion: ProtocolVersion, ciphertextLength: Int64): Array<Int8> {
    // * TLSCiphertext.opaque_type || TLSCiphertext.legacy_record_version || TLSCiphertext.length
    // byte[] additional_data = new byte[5];
    TlsUtils.writeUint8(recordType, additional_data, 0)
    TlsUtils.writeVersion(recordVersion, additional_data, 1)
    TlsUtils.writeUint16(ciphertextLength, additional_data, 3)
    return additional_data
    }

    static public func hkdfExpandLabel(secret: TlsSecret, cryptoHashAlgorithm: Int64, label: String, length: Int64): TlsSecret {
    return TlsCryptoUtils.hkdfExpandLabel(secret, cryptoHashAlgorithm, label, TlsUtils.EMPTY_BYTES, length)
    }

}