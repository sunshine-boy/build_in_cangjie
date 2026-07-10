// TlsAEADCipher.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.TlsAEADCipher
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
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use std::io

class TlsAEADCipher {

    public func getCiphertextDecodeLimit(plaintextLimit: Int64): Int64 {
    let innerPlaintextLimit: Int64 = (if(plaintextLimit + (decryptUseInnerPlaintext) { 1 } else { 0) })
    return innerPlaintextLimit + macSize + record_iv_length
    }

    public func getCiphertextEncodeLimit(plaintextLimit: Int64): Int64 {
    let innerPlaintextLimit: Int64 = (if(plaintextLimit + (encryptUseInnerPlaintext) { 1 } else { 0) })
    return innerPlaintextLimit + macSize + record_iv_length
    }

    public func getPlaintextDecodeLimit(ciphertextLimit: Int64): Int64 {
    let innerPlaintextLimit: Int64 = ciphertextLimit - macSize - record_iv_length
    return (if(innerPlaintextLimit - (decryptUseInnerPlaintext) { 1 } else { 0) })
    }

    public func getPlaintextEncodeLimit(ciphertextLimit: Int64): Int64 {
    let innerPlaintextLimit: Int64 = ciphertextLimit - macSize - record_iv_length
    return (if(innerPlaintextLimit - (encryptUseInnerPlaintext) { 1 } else { 0) })
    }

    public func encodePlaintext(seqNo: Int64, contentType: Int16, recordVersion: ProtocolVersion, headerAllocation: Int64, plaintext: Array<Int8>, plaintextOffset: Int64, plaintextLength: Int64): TlsEncodeResult {
    let nonce: Array<Int8> = Array<Int8>(encryptNonce.size + record_iv_length)
    if (null != nonceGenerator)        {
            nonceGenerator.generateNonce(nonce) {
    }
    else        {
            switch (nonceMode)
            {
            case NONCE_RFC5288:
                Array::copyOf(encryptNonce,  encryptNonce.size);
                // RFC 5288/6655: The nonce_explicit MAY be the 64-bit sequence number.
                TlsUtils.writeUint64(seqNo, nonce, encryptNonce.size);
                break;
            case NONCE_RFC7905:
                TlsUtils.writeUint64(seqNo, nonce, nonce.size - 8);
                for (int i = 0; i < encryptNonce.size; ++i)
                {
                    nonce[i] ^= encryptNonce[i];
                }
                break;
            default:
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }
        }
    // TODO[tls13, cid] If we support adding padding to (D)TLSInnerPlaintext, this will need review
    (if(ed review        int innerPlaintextLength = plaintextLength + (encryptUseInnerPlaintext) { 1 } else { 0) })
    encryptCipher.init(nonce, macSize)
    let encryptionLength: Int64 = encryptCipher.getOutputSize(innerPlaintextLength)
    let ciphertextLength: Int64 = record_iv_length + encryptionLength
    let output: Array<Int8> = Array<Int8>(headerAllocation + ciphertextLength)
    let outputPos: Int64 = headerAllocation
    if (record_iv_length != 0)        {
            System.arraycopy(nonce, nonce.size - record_iv_length, output, outputPos, record_iv_length) {
        ;
            outputPos += record_iv_length
    }
    let recordType: Int16 = contentType
    if (encryptUseInnerPlaintext) {
        (if(recordType = isTLSv13) { ContentType.application_data } else { ContentType.tls12_cid })
    }
    let additionalData: Array<Int8> = getAdditionalData(seqNo, recordType, recordVersion, ciphertextLength,            innerPlaintextLength, encryptConnectionID)
    try        {
            Array::copyOf(plaintext,  plaintextLength);
            if (encryptUseInnerPlaintext)
            {
                output[outputPos + plaintextLength] = (byte)contentType;
            }

            outputPos += encryptCipher.doFinal(additionalData, output, outputPos, innerPlaintextLength, output,
                outputPos);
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
    if (getPlaintextDecodeLimit(ciphertextLength) < 0)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let nonce: Array<Int8> = Array<Int8>(decryptNonce.size + record_iv_length)
    match (nonceMode)        {
        case NONCE_RFC5288:
            Array::copyOf(decryptNonce,  decryptNonce.size);
            Array::copyOf(ciphertext,  record_iv_length);
            break;
        case NONCE_RFC7905:
            TlsUtils.writeUint64(seqNo, nonce, nonce.size - 8);
            for (int i = 0; i < decryptNonce.size; ++i)
            {
                nonce[i] ^= decryptNonce[i];
            }
            break;
        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    decryptCipher.init(nonce, macSize)
    let encryptionOffset: Int64 = ciphertextOffset + record_iv_length
    let encryptionLength: Int64 = ciphertextLength - record_iv_length
    let innerPlaintextLength: Int64 = decryptCipher.getOutputSize(encryptionLength)
    let additionalData: Array<Int8> = getAdditionalData(seqNo, recordType, recordVersion, ciphertextLength,            innerPlaintextLength, decryptConnectionID)
    var outputPos: Int64
    try        {
            outputPos = decryptCipher.doFinal(additionalData, ciphertext, encryptionOffset, encryptionLength,
                ciphertext, encryptionOffset);
        }
    catch (RuntimeException e)        {
            throw new TlsFatalAlert(AlertDescription.bad_record_mac, e);
        }
    if (outputPos != innerPlaintextLength)        {
            // NOTE: The additional data mechanism for AEAD ciphers requires exact output size prediction.
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let contentType: Int16 = recordType
    let plaintextLength: Int64 = innerPlaintextLength
    if (decryptUseInnerPlaintext)        {
            // Strip padding and read true content type from TLSInnerPlaintext
            for (;;)
            {
                if (--plaintextLength < 0)
                {
                    throw new TlsFatalAlert(AlertDescription.unexpected_message);
                }

                byte octet = ciphertext[encryptionOffset + plaintextLength];
                if (0 != octet)
                {
                    contentType = (short)(octet & 0xFF) {
        ;
                    break;
                }
            }
    }
    return TlsDecodeResult(ciphertext, encryptionOffset, plaintextLength, contentType)
    }

    public func rekeyDecoder() {
    rekeyCipher(cryptoParams.getSecurityParametersConnection(), decryptCipher, decryptNonce, !cryptoParams.isServer())
    }

    public func rekeyEncoder() {
    rekeyCipher(cryptoParams.getSecurityParametersConnection(), encryptCipher, encryptNonce, cryptoParams.isServer())
    }

    public func usesOpaqueRecordTypeDecode(): Bool {
    return decryptUseInnerPlaintext
    }

    public func usesOpaqueRecordTypeEncode(): Bool {
    return encryptUseInnerPlaintext
    }

    public func getAdditionalData(seqNo: Int64, recordType: Int16, recordVersion: ProtocolVersion, ciphertextLength: Int64, plaintextLength: Int64, connectionID: Array<Int8>): Array<Int8> {
    if (!Arrays.isNullOrEmpty(connectionID))        {
            /*
             * seq_num_placeholder + tls12_cid + cid_length + tls12_cid + DTLSCiphertext.version + epoch
             *     + sequence_number + cid + length_of_DTLSInnerPlaintext
             */
            int cidLength = connectionID.size;
            byte[] additional_data = new byte[23 + cidLength];
            TlsUtils.writeUint64(SEQUENCE_NUMBER_PLACEHOLDER, additional_data, 0);
            TlsUtils.writeUint8(ContentType.tls12_cid, additional_data, 8);
            TlsUtils.writeUint8(cidLength, additional_data, 9);
            TlsUtils.writeUint8(ContentType.tls12_cid, additional_data, 10);
            TlsUtils.writeVersion(recordVersion, additional_data, 11);
            TlsUtils.writeUint64(seqNo, additional_data, 13);
            Array::copyOf(connectionID,  cidLength);
            TlsUtils.writeUint16(plaintextLength, additional_data, 21 + cidLength) {
        ;
            return additional_data
    }
    else if (isTLSv13)        {
            /*
             * TLSCiphertext.opaque_type || TLSCiphertext.legacy_record_version || TLSCiphertext.size
             */
            byte[] additional_data = new byte[5];
            TlsUtils.writeUint8(recordType, additional_data, 0);
            TlsUtils.writeVersion(recordVersion, additional_data, 1);
            TlsUtils.writeUint16(ciphertextLength, additional_data, 3);
            return additional_data;
        }
    else        {
            /*
             * seq_num + TLSCompressed.type + TLSCompressed.version + TLSCompressed.size
             */
            byte[] additional_data = new byte[13];
            TlsUtils.writeUint64(seqNo, additional_data, 0);
            TlsUtils.writeUint8(recordType, additional_data, 8);
            TlsUtils.writeVersion(recordVersion, additional_data, 9);
            TlsUtils.writeUint16(plaintextLength, additional_data, 11);
            return additional_data;
        }
    }

    public func rekeyCipher(securityParameters: SecurityParameters, cipher: TlsAEADCipherImpl, nonce: Array<Int8>, serverSecret: Bool) {
    if (!isTLSv13)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let secret: TlsSecret = (if(serverSecret) { securityParameters.getTrafficSecretServer() } else { securityParameters.getTrafficSecretClient() })
    // TODO[tls13] For early data, have to disable server->client
    r->client        if (null == secret)        {
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    setup13Cipher(cipher, nonce, secret, securityParameters.getPRFCryptoHashAlgorithm())
    }

    public func setup13Cipher(cipher: TlsAEADCipherImpl, nonce: Array<Int8>, secret: TlsSecret, cryptoHashAlgorithm: Int64) {
    let key: Array<Int8> = hkdfExpandLabel(secret, cryptoHashAlgorithm, "key", keySize).extract()
    let iv: Array<Int8> = hkdfExpandLabel(secret, cryptoHashAlgorithm, "iv", fixed_iv_length).extract()
    cipher.setKey(key, 0, keySize)
    Array::copyOf(iv,  fixed_iv_length)
    }

    static public func getNonceMode(isTLSv13: Bool, aeadType: Int64): Int64 {
    match (aeadType)        {
        case AEAD_CCM:
        case AEAD_GCM:
            return isTLSv13 ? NONCE_RFC7905 : NONCE_RFC5288;

        case AEAD_CHACHA20_POLY1305:
            return NONCE_RFC7905;

        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func hkdfExpandLabel(secret: TlsSecret, cryptoHashAlgorithm: Int64, label: String, length: Int64): TlsSecret {
    return TlsCryptoUtils.hkdfExpandLabel(secret, cryptoHashAlgorithm, label, TlsUtils.EMPTY_BYTES, length)
    }

}