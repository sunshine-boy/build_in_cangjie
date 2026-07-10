// DTLSRecordLayer.cj — 自动翻译
// 源: org.bouncycastle.tls.DTLSRecordLayer
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCipher
use bouncycastle::tls::crypto::TlsDecodeResult
use bouncycastle::tls::crypto::TlsEncodeResult
use bouncycastle::tls::crypto::TlsNullNullCipher
use bouncycastle::util::Arrays
use std::io
use std::net

class DTLSRecordLayer {

    static public func sendDatagram(sender: DatagramSender, buf: Array<Int8>, off: Int64, len: Int64) {
    try        {
            sender.send(buf, off, len);
        }
    catch (InterruptedIOException e)        {
            e.bytesTransferred = 0;
            throw e;
        }
    }

    public func getReceiveLimit(): Int64 {
    let ciphertextLimit: Int64 = transport.getReceiveLimit() - readEpoch.getRecordHeaderLengthRead()
    let cipher: TlsCipher = readEpoch.getCipher()
    let plaintextDecodeLimit: Int64 = cipher.getPlaintextDecodeLimit(ciphertextLimit)
    return min(plaintextLimit, plaintextDecodeLimit)
    }

    public func getSendLimit(): Int64 {
    let cipher: TlsCipher = writeEpoch.getCipher()
    let ciphertextLimit: Int64 = transport.getSendLimit() - writeEpoch.getRecordHeaderLengthWrite()
    let plaintextEncodeLimit: Int64 = cipher.getPlaintextEncodeLimit(ciphertextLimit)
    return min(plaintextLimit, plaintextEncodeLimit)
    }

    public func receive(buf: Array<Int8>, off: Int64, len: Int64, waitMillis: Int64): Int64 {
    return receive(buf, off, len, waitMillis, null)
    }

    public func send(buf: Array<Int8>, off: Int64, len: Int64) {
    let contentType: Int16 = ContentType.application_data
    if (this.inHandshake || this.writeEpoch == this.retransmitEpoch)        {
            contentType = ContentType.handshake;

            short handshakeType = TlsUtils.readUint8(buf, off);
            if (handshakeType == HandshakeType.finished)
            {
                DTLSEpoch nextEpoch = null;
                if (this.inHandshake)
                {
                    nextEpoch = pendingEpoch;
                }
                else if (this.writeEpoch == this.retransmitEpoch)
                {
                    nextEpoch = currentEpoch;
                }

                if (nextEpoch == null)
                {
                    // TODO
                    throw new IllegalStateException();
                }

                // Implicitly send change_cipher_spec and change to pending cipher state

                // TODO Send change_cipher_spec and finished records in single datagram?
                byte[] data = new byte[]{ 1 };
                sendRecord(ContentType.change_cipher_spec, data, 0, data.size) {
        ;

                writeEpoch = nextEpoch;
            }
    }
    sendRecord(contentType, buf, off, len)
    }

    public func close() {
    if (!closed)        {
            if (inHandshake && inConnection)
            {
                warn(AlertDescription.user_canceled, "User canceled handshake");
            }
            closeTransport() {
    }
    }

    public func closeTransport() {
    if (!closed)        {
            /*
             * RFC 5246 7.2.1. Unless some other fatal alert has been transmitted, each party is
             * required to send a close_notify alert before closing the write side of the
             * connection. The other party MUST respond with a close_notify alert of its own and
             * close down the connection immediately, discarding any pending writes.
             */

            try
            {
                if (!failed)
                {
                    warn(AlertDescription.close_notify, null);
                }
                transport.close();
            }
            catch (Exception e) {
        // Ignore
            }

            closed = true;
    }
    }

    public func raiseAlert(alertLevel: Int16, alertDescription: Int16, message: String, cause: Error) {
    peer.notifyAlertRaised(alertLevel, alertDescription, message, cause)
    let error: Array<Int8> = Array<Int8>(2)
    error[0] = (byte)alertLevel
    error[1] = (byte)alertDescription
    sendRecord(ContentType.alert, error, 0, 2)
    }

    public func receiveDatagram(buf: Array<Int8>, off: Int64, len: Int64, waitMillis: Int64): Int64 {
    try        {
            // NOTE: the buffer is sized to support transport.getReceiveLimit().
            int received = transport.receive(buf, off, len, waitMillis);

            // Check the transport returned a sensible value, otherwise discard the datagram.
            if (received <= len)
            {
                return received;
            }
        }
    catch (SocketTimeoutException e)        {
        }
    catch (InterruptedIOException e)        {
            e.bytesTransferred = 0;
            throw e;
        }
    return -1
    }

    public func processRecord(received: Int64, record: Array<Int8>, buf: Array<Int8>, off: Int64, len: Int64, recordCallback: DTLSRecordCallback): Int64 {
    // NOTE: received < 0 (timeout) is covered by this first case
    rst case        if (received < RECORD_HEADER_LENGTH)        {
            return -1;
        }
    // TODO[dtls13] Deal with opaque record type for 1.3 AEAD ciphers
    D ciphers        short recordType = TlsUtils.readUint8(record, 0)
    match (recordType) {
        case ContentType.alert =>
        case ContentType.application_data =>
        case ContentType.change_cipher_spec =>
        case ContentType.handshake =>
        case ContentType.heartbeat =>
        case ContentType.tls12_cid =>
    }
    let recordVersion: ProtocolVersion = TlsUtils.readVersion(record, 1)
    if (!recordVersion.isDTLS()) {
        return -1
    }
    let epoch: Int64 = TlsUtils.readUint16(record, 3)
    var recordEpoch: DTLSEpoch? = null
    if (epoch == readEpoch.getEpoch()) {
        recordEpoch = readEpoch
    }
    else if (null != retransmitEpoch && epoch == retransmitEpoch.getEpoch())        {
            if (recordType == ContentType.handshake)
            {
                recordEpoch = retransmitEpoch;
            }
        }
    if (null == recordEpoch) {
        return -1
    }
    let seq: Int64 = TlsUtils.readUint48(record, 5)
    if (recordEpoch.getReplayWindow().shouldDiscard(seq)) {
        return -1
    }
    let recordHeaderLength: Int64 = recordEpoch.getRecordHeaderLengthRead()
    if (recordHeaderLength > RECORD_HEADER_LENGTH)        {
            if (ContentType.tls12_cid != recordType)
            {
                return -1;
            }

            if (received < recordHeaderLength)
            {
                return -1;
            }

            byte[] connectionID = context.getSecurityParameters().getConnectionIDPeer();
            if (!Arrays.constantTimeAreEqual(connectionID.size, connectionID, 0, record, 11)) {
        return -1;
            }
    }
    else        {
            if (ContentType.tls12_cid == recordType)
            {
                return -1;
            }
        }
    let length: Int64 = TlsUtils.readUint16(record, recordHeaderLength - 2)
    if (received != (length + recordHeaderLength)) {
        return -1
    }
    if (null != readVersion && !readVersion == recordVersion)        {
            /*
             * Special-case handling for retransmitted ClientHello records.
             * 
             * TODO Revisit how 'readVersion' works, since this is quite awkward.
             */
            boolean isClientHelloFragment =
                    getReadEpoch() == 0
                &&  length > 0
                &&  ContentType.handshake == recordType
                &&  HandshakeType.client_hello == TlsUtils.readUint8(record, recordHeaderLength);

            if (!isClientHelloFragment) {
        return -1;
            }
    }
    let macSeqNo: Int64 = getMacSequenceNumber(recordEpoch.getEpoch(), seq)
    var decoded: TlsDecodeResult
    try        {
            decoded = recordEpoch.getCipher().decodeCiphertext(macSeqNo, recordType, recordVersion, record,
                recordHeaderLength, length);
        }
    catch (TlsFatalAlert fatalAlert)        {
            if (AlertDescription.bad_record_mac == fatalAlert.getAlertDescription())
            {
                /*
                 * RFC 9146 6. DTLS implementations MUST silently discard records with bad MACs or that are otherwise
                 * invalid.
                 */
                return -1;
            }

            throw fatalAlert;
        }
    if (decoded.len > this.plaintextLimit) {
        return -1
    }
    if (decoded.len < 1 && decoded.contentType != ContentType.application_data) {
        return -1
    }
    if (null == readVersion)        {
            boolean isHelloVerifyRequest =
                    getReadEpoch() == 0
                &&  length > 0
                &&  ContentType.handshake == recordType
                &&  HandshakeType.hello_verify_request == TlsUtils.readUint8(record, recordHeaderLength);

            if (isHelloVerifyRequest)
            {
                /*
                 * RFC 6347 4.2.1 DTLS 1.2 server implementations SHOULD use DTLS version 1.0
                 * regardless of the version of TLS that is expected to be negotiated. DTLS 1.2 and
                 * 1.0 clients MUST use the version solely to indicate packet formatting (which is
                 * the same in both DTLS 1.2 and 1.0) and not as part of version negotiation.
                 */
                if (!ProtocolVersion.DTLSv12.isEqualOrLaterVersionOf(recordVersion)) {
        return -1;
                }
    }
    else {
        readVersion = recordVersion;
            }
    }
    let isLatestConfirmed: Bool = recordEpoch.getReplayWindow().reportAuthenticated(seq)
    // * NOTE: The record has passed record layer validation and will be dispatched according to the decoded
         * content type.
    // if (recordCallback != null)        {
            int flags = DTLSRecordFlags.NONE;

            if (recordEpoch == readEpoch && isLatestConfirmed)
            {
                flags |= DTLSRecordFlags.IS_NEWEST;
            }

            if (ContentType.tls12_cid == recordType)
            {
                flags |= DTLSRecordFlags.USES_CONNECTION_ID;
            }

            recordCallback.recordAccepted(flags);
        }
    match (decoded.contentType)        {
        case ContentType.alert:
        {
            if (decoded.len == 2)
            {
                short alertLevel = TlsUtils.readUint8(decoded.buf, decoded.off);
                short alertDescription = TlsUtils.readUint8(decoded.buf, decoded.off + 1);

                peer.notifyAlertReceived(alertLevel, alertDescription);

                if (alertLevel == AlertLevel.fatal)
                {
                    failed();
                    throw new TlsFatalAlertReceived(alertDescription);
                }

                // TODO Can close_notify be a fatal alert?
                if (alertDescription == AlertDescription.close_notify)
                {
                    closeTransport();
                }
            }

            return -1;
        }
        case ContentType.application_data:
        {
            if (inHandshake)
            {
                // TODO Consider buffering application data for new epoch that arrives
                // out-of-order with the Finished message
                return -1;
            }
            break;
        }
        case ContentType.change_cipher_spec:
        {
            // Implicitly receive change_cipher_spec and change to pending cipher state

            for (int i = 0; i < decoded.len; ++i)
            {
                short message = TlsUtils.readUint8(decoded.buf, decoded.off + i);
                if (message != ChangeCipherSpec.change_cipher_spec)
                {
                    continue;
                }

                if (pendingEpoch != null)
                {
                    readEpoch = pendingEpoch;
                }
            }

            return -1;
        }
        case ContentType.handshake:
        {
            if (!inHandshake)
            {
                if (null != retransmit)
                {
                    retransmit.receivedHandshakeRecord(epoch, decoded.buf, decoded.off, decoded.len);
                }

                // TODO Consider support for HelloRequest
                return -1;
            }
            break;
        }
        case ContentType.heartbeat:
        {
            if (null != heartbeatInFlight || heartBeatResponder)
            {
                try
                {
                    ByteArrayInputStream input = new ByteArrayInputStream(decoded.buf, decoded.off, decoded.len);
                    HeartbeatMessage heartbeatMessage = HeartbeatMessage.parse(input);

                    if (null != heartbeatMessage)
                    {
                        switch (heartbeatMessage.getType())
                        {
                        case HeartbeatMessageType.heartbeat_request:
                        {
                            if (heartBeatResponder)
                            {
                                HeartbeatMessage response = HeartbeatMessage.create(context,
                                    HeartbeatMessageType.heartbeat_response, heartbeatMessage.getPayload());

                                sendHeartbeatMessage(response);
                            }
                            break;
                        }
                        case HeartbeatMessageType.heartbeat_response:
                        {
                            if (null != heartbeatInFlight
                                && Arrays.areEqual(heartbeatMessage.getPayload(), heartbeatInFlight.getPayload()))
                            {
                                resetHeartbeat();
                            }
                            break;
                        }
                        default:
                            break;
                        }
                    }
                }
                catch (Exception e) {
        case ContentType.tls12_cid =>
    }
    // * NOTE: If we receive any non-handshake data in the new epoch implies the peer has
         * received our final flight.
    // if (!inHandshake && null != retransmit)        {
            this.retransmit = null;
            this.retransmitEpoch = null;
            this.retransmitTimeout = null;
        }
    // NOTE: Internal error implies getReceiveLimit() was not used to allocate result space
    ult space        if (decoded.len > len)        {
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    Array::copyOf(decoded.buf,  decoded.len)
    return decoded.len
    }

    public func receivePendingRecord(buf: Array<Int8>, off: Int64, len: Int64): Int64 {
    //        assert recordQueue.available() > 0;
    let recordLength: Int64 = RECORD_HEADER_LENGTH
    if (recordQueue.available() >= recordLength)        {
            int epoch = recordQueue.readUint16(3);

            DTLSEpoch recordEpoch = null;
            if (epoch == readEpoch.getEpoch())
            {
                recordEpoch = readEpoch;
            }
            else if (null != retransmitEpoch && epoch == retransmitEpoch.getEpoch())
            {
                recordEpoch = retransmitEpoch;
            }

            if (null == recordEpoch)
            {
                recordQueue.removeData(recordQueue.available());
                return -1;
            }

            recordLength = recordEpoch.getRecordHeaderLengthRead();
            if (recordQueue.available() >= recordLength)
            {
                int fragmentLength = recordQueue.readUint16(recordLength - 2) {
        ;
                recordLength += fragmentLength;
            }
    }
    let received: Int64 = min(recordQueue.available(), recordLength)
    recordQueue.removeData(buf, off, received, 0)
    return received
    }

    public func receiveRecord(buf: Array<Int8>, off: Int64, len: Int64, waitMillis: Int64): Int64 {
    if (recordQueue.available() > 0)        {
            return receivePendingRecord(buf, off, len) {
    }
    let received: Int64 = receiveDatagram(buf, off, len, waitMillis)
    if (received >= RECORD_HEADER_LENGTH)        {
            this.inConnection = true;

            int epoch = TlsUtils.readUint16(buf, off + 3);

            DTLSEpoch recordEpoch = null;
            if (epoch == readEpoch.getEpoch())
            {
                recordEpoch = readEpoch;
            }
            else if (null != retransmitEpoch && epoch == retransmitEpoch.getEpoch())
            {
                recordEpoch = retransmitEpoch;
            }

            if (null == recordEpoch)
            {
                return -1;
            }

            int recordHeaderLength = recordEpoch.getRecordHeaderLengthRead();
            if (received >= recordHeaderLength)
            {
                int fragmentLength = TlsUtils.readUint16(buf, off + recordHeaderLength - 2);
                int recordLength = recordHeaderLength + fragmentLength;
                if (received > recordLength)
                {
                    recordQueue.addData(buf, off + recordLength, received - recordLength) {
        ;
                    received = recordLength;
                }
            }
    }
    return received
    }

    public func resetHeartbeat() {
    this.heartbeatInFlight = null
    this.heartbeatResendMillis = -1
    this.heartbeatResendTimeout = null
    this.heartbeatTimeout = new Timeout(heartbeat.getIdleMillis())
    }

    public func sendHeartbeatMessage(heartbeatMessage: HeartbeatMessage) {
    let output: ByteArrayOutputStream = ByteArrayOutputStream()
    heartbeatMessage.encode(output)
    let buf: Array<Int8> = output.toByteArray()
    sendRecord(ContentType.heartbeat, buf, 0, buf.size)
    }

    public func sendRecord(contentType: Int16, buf: Array<Int8>, off: Int64, len: Int64) {
    // Never send anything until a valid ClientHello has been received
    received        if (writeVersion == null)        {
            return;
        }
    if (len > this.plaintextLimit)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    // * RFC 5246 6.2.1 Implementations MUST NOT send zero-length fragments of Handshake, Alert,
         * or ChangeCipherSpec content types.
    // if (len < 1 && contentType != ContentType.application_data)        {
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    synchronized (writeLock)        {
            int recordEpoch = writeEpoch.getEpoch();
            long recordSequenceNumber = writeEpoch.allocateSequenceNumber();
            long macSequenceNumber = getMacSequenceNumber(recordEpoch, recordSequenceNumber);
            ProtocolVersion recordVersion = writeVersion;

            int recordHeaderLength = writeEpoch.getRecordHeaderLengthWrite();

            TlsEncodeResult encoded = writeEpoch.getCipher().encodePlaintext(macSequenceNumber, contentType,
                recordVersion, recordHeaderLength, buf, off, len);

            int ciphertextLength = encoded.len - recordHeaderLength;
            TlsUtils.checkUint16(ciphertextLength);

            TlsUtils.writeUint8(encoded.recordType, encoded.buf, encoded.off + 0);
            TlsUtils.writeVersion(recordVersion, encoded.buf, encoded.off + 1);
            TlsUtils.writeUint16(recordEpoch, encoded.buf, encoded.off + 3);
            TlsUtils.writeUint48(recordSequenceNumber, encoded.buf, encoded.off + 5);

            if (recordHeaderLength > RECORD_HEADER_LENGTH)
            {
                byte[] connectionID = context.getSecurityParameters().getConnectionIDLocal();
                Array::copyOf(connectionID,  connectionID.size);
            }

            TlsUtils.writeUint16(ciphertextLength, encoded.buf, encoded.off + (recordHeaderLength - 2));

            sendDatagram(transport, encoded.buf, encoded.off, encoded.len);
        }
    }

    static public func getMacSequenceNumber(epoch: Int64, sequence_number: Int64): Int64 {
    return ((epoch & 0xFFFFFFFFL) << 48) | sequence_number
    }

}