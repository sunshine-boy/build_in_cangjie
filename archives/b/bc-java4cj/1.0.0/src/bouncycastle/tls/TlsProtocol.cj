// TlsProtocol.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsProtocol
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::collection
use std::io

class TlsProtocol {

    public func isLegacyConnectionState(): Bool {
    match (connection_state) {
        case CS_START =>
        case CS_CLIENT_HELLO =>
        case CS_SERVER_HELLO =>
        case CS_SERVER_SUPPLEMENTAL_DATA =>
        case CS_SERVER_CERTIFICATE =>
        case CS_SERVER_CERTIFICATE_STATUS =>
        case CS_SERVER_KEY_EXCHANGE =>
        case CS_SERVER_CERTIFICATE_REQUEST =>
        case CS_SERVER_HELLO_DONE =>
        case CS_CLIENT_SUPPLEMENTAL_DATA =>
        case CS_CLIENT_CERTIFICATE =>
        case CS_CLIENT_KEY_EXCHANGE =>
        case CS_CLIENT_CERTIFICATE_VERIFY =>
        case CS_CLIENT_FINISHED =>
        case CS_SERVER_SESSION_TICKET =>
        case CS_SERVER_FINISHED =>
        case CS_END =>
        return true
        case CS_SERVER_HELLO_RETRY_REQUEST =>
        case CS_CLIENT_HELLO_RETRY =>
        case CS_SERVER_ENCRYPTED_EXTENSIONS =>
        case CS_SERVER_CERTIFICATE_VERIFY =>
        case CS_CLIENT_END_OF_EARLY_DATA =>
    }
    }

    public func isTLSv13ConnectionState(): Bool {
    match (connection_state) {
        case CS_START =>
        case CS_CLIENT_HELLO =>
        case CS_SERVER_HELLO_RETRY_REQUEST =>
        case CS_CLIENT_HELLO_RETRY =>
        case CS_SERVER_HELLO =>
        case CS_SERVER_ENCRYPTED_EXTENSIONS =>
        case CS_SERVER_CERTIFICATE_REQUEST =>
        case CS_SERVER_CERTIFICATE =>
        case CS_SERVER_CERTIFICATE_VERIFY =>
        case CS_SERVER_FINISHED =>
        case CS_CLIENT_END_OF_EARLY_DATA =>
        case CS_CLIENT_CERTIFICATE =>
        case CS_CLIENT_CERTIFICATE_VERIFY =>
        case CS_CLIENT_FINISHED =>
        case CS_END =>
        return true
        case CS_SERVER_SUPPLEMENTAL_DATA =>
        case CS_SERVER_CERTIFICATE_STATUS =>
        case CS_SERVER_KEY_EXCHANGE =>
        case CS_SERVER_HELLO_DONE =>
        case CS_CLIENT_SUPPLEMENTAL_DATA =>
        case CS_CLIENT_KEY_EXCHANGE =>
        case CS_SERVER_SESSION_TICKET =>
    }
    }

    public func renegotiate(): Bool {
    //        TlsContext context = getContext();
    //        if (null == context.getSecurityParametersConnection() || isClosed())
    //        {
    //            throw new IllegalStateException("No connection");
    //        }
    //        if (!appDataReady)
    //        {
    //            throw new IllegalStateException("Initial handshake in progress");
    //        }
    //        return null == context.getSecurityParametersHandshake() && CS_END == connection_state;
    //
    }

    public func resumeHandshake() {
    if (!blocking)        {
            throw new IllegalStateException("Cannot use resumeHandshake() in non-blocking mode!") {
    }
    if (!isHandshaking())        {
            throw new IllegalStateException("No handshake in progress") {
    }
    blockForHandshake()
    }

    public func closeConnection() {
    recordStream.close()
    }

    public func getRenegotiationPolicy(): Int64 {
    return RenegotiationPolicy.DENY
    }

    public func handleAlertMessage(alertLevel: Int16, alertDescription: Int16) {
    getPeer().notifyAlertReceived(alertLevel, alertDescription)
    if (alertLevel == AlertLevel.warning)        {
            handleAlertWarningMessage(alertDescription) {
    }
    else        {
            handleFailure();

            throw new TlsFatalAlertReceived(alertDescription);
        }
    }

    public func handleAlertWarningMessage(alertDescription: Int16) {
    match (alertDescription)        {
        /*
         * RFC 5246 7.2.1. The other party MUST respond with a close_notify alert of its own
         * and close down the connection immediately, discarding any pending writes.
         */
        case AlertDescription.close_notify:
        {
            if (!appDataReady)
            {
                throw new TlsFatalAlert(AlertDescription.handshake_failure);
            }
            handleClose(false);
            break;
        }
        case AlertDescription.no_certificate:
        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message);
        }
        case AlertDescription.no_renegotiation:
        {
            // TODO[reneg] Give peer the option to tolerate this
            throw new TlsFatalAlert(AlertDescription.handshake_failure) {
    }
    }

    public func handleChangeCipherSpecMessage() {
    }

    public func handleClose(user_canceled: Bool) {
    if (!closed)        {
            this.closed = true;

            if (!appDataReady)
            {
                cleanupHandshake();

                if (user_canceled)
                {
                    raiseAlertWarning(AlertDescription.user_canceled, "User canceled handshake");
                }
            }

            raiseAlertWarning(AlertDescription.close_notify, "Connection closed");

            closeConnection();

            getPeer().notifyConnectionClosed() {
    }
    }

    public func handleException(alertDescription: Int16, message: String, e: Error) {
    if ((appDataReady || isResumableHandshake()) && (e instanceof InterruptedIOException)) {
        return
    }
    if (!closed)        {
            raiseAlertFatal(alertDescription, message, e);

            handleFailure() {
    }
    }

    public func handleFailure() {
    this.closed = true
    this.failed = true
    // * RFC 2246 7.2.1. The session becomes unresumable if any connection is terminated
         * without proper close_notify messages with level equal to warning.
    // TODO This isn't quite in the right place. Also, as of TLS 1.1 the above is obsolete.
    // bsolete.        invalidateSession();
    if (!appDataReady)        {
            cleanupHandshake() {
    }
    closeConnection()
    getPeer().notifyConnectionClosed()
    }

    public func handleRenegotiation(): Bool {
    let renegotiationPolicy: Int64 = RenegotiationPolicy.DENY
    // * Never renegotiate without secure renegotiation and server certificate authentication. Also, per RFC
         * 7627 5.4, renegotiation MUST be disabled for session resumption without extended_master_secret.
    // {
            SecurityParameters securityParameters = getContext().getSecurityParametersConnection();
            if (null != securityParameters &&
                securityParameters.isSecureRenegotiation() &&
                (!securityParameters.isResumedSession() || securityParameters.isExtendedMasterSecret()))
            {
                Certificate serverCertificate = ConnectionEnd.server == securityParameters.getEntity()
                    ?   securityParameters.getLocalCertificate()
                    :   securityParameters.getPeerCertificate();

                if (null != serverCertificate && !serverCertificate.isEmpty())
                {
                    renegotiationPolicy = getRenegotiationPolicy();
                }
            }
        }
    match (renegotiationPolicy)        {
        case RenegotiationPolicy.ACCEPT:
        {
            beginHandshake(true);
            return true;
        }
        case RenegotiationPolicy.IGNORE:
        {
            return false;
        }
        case RenegotiationPolicy.DENY:
        default:
        {
            refuseRenegotiation() {
    }
    }

    public func applyMaxFragmentLengthExtension(maxFragmentLength: Int16) {
    if (maxFragmentLength >= 0)        {
            if (!MaxFragmentLength.isValid(maxFragmentLength))
            {
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }

            int plainTextLimit = 1 << (8 + maxFragmentLength);
            recordStream.setPlaintextLimit(plainTextLimit) {
    }
    }

    public func checkReceivedChangeCipherSpec(expected: Bool) {
    if (expected != receivedChangeCipherSpec)        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message) {
    }
    }

    public func blockForHandshake() {
    while (this.connection_state != CS_END)        {
            if (isClosed())
            {
                // NOTE: Any close during the handshake should have raised an exception.
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }

            safeReadRecord() {
    }
    }

    public func beginHandshake(renegotiation: Bool) {
    let context: AbstractTlsContext = getContextAdmin()
    let peer: TlsPeer = getPeer()
    this.maxHandshakeMessageSize = TlsUtils.getMaxHandshakeMessageSize(peer)
    this.handshakeHash = new DeferredHash(context)
    this.connection_state = CS_START
    this.selectedPSK13 = false
    context.handshakeBeginning(peer)
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    if (renegotiation != securityParameters.isRenegotiating())        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    securityParameters.extendedPadding = peer.shouldUseExtendedPadding()
    }

    public func cleanupHandshake() {
    let context: TlsContext = getContext()
    if (null != context)        {
            SecurityParameters securityParameters = context.getSecurityParameters();
            if (null != securityParameters)
            {
                securityParameters.clear() {
        ;
            }
    }
    this.tlsSession = null
    this.sessionParameters = null
    this.sessionMasterSecret = null
    this.retryCookie = null
    this.retryGroup = -1
    this.clientExtensions = null
    this.serverExtensions = null
    this.selectedPSK13 = false
    this.receivedChangeCipherSpec = false
    this.expectSessionTicket = false
    }

    public func completeHandshake() {
    try        {
            AbstractTlsContext context = getContextAdmin();
            SecurityParameters securityParameters = context.getSecurityParametersHandshake();

            if (!context.isHandshaking() ||
                null == securityParameters.getLocalVerifyData() ||
                null == securityParameters.getPeerVerifyData())
            {
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }

            this.recordStream.finaliseHandshake();
            this.connection_state = CS_END;

            // TODO Prefer to set to null, but would need guards elsewhere
            this.handshakeHash = new DeferredHash(context);

            this.alertQueue.shrink();
            this.handshakeQueue.shrink();

            ProtocolVersion negotiatedVersion = securityParameters.getNegotiatedVersion();

            this.appDataSplitEnabled = !TlsUtils.isTLSv11(negotiatedVersion);
            this.appDataReady = true;

            this.keyUpdateEnabled = TlsUtils.isTLSv13(negotiatedVersion);

            if (blocking)
            {
                this.tlsInputStream = new TlsInputStream(this);
                this.tlsOutputStream = new TlsOutputStream(this);
            }

            if (this.sessionParameters == null)
            {
                this.sessionMasterSecret = securityParameters.getMasterSecret();

                this.sessionParameters = new SessionParameters.Builder()
                    .setCipherSuite(securityParameters.getCipherSuite())
                    .setExtendedMasterSecret(securityParameters.isExtendedMasterSecret())
                    .setLocalCertificate(securityParameters.getLocalCertificate())
                    .setMasterSecret(context.getCrypto().adoptSecret(this.sessionMasterSecret))
                    .setNegotiatedVersion(securityParameters.getNegotiatedVersion())
                    .setPeerCertificate(securityParameters.getPeerCertificate())
                    .setPSKIdentity(securityParameters.getPSKIdentity())
                    .setSRPIdentity(securityParameters.getSRPIdentity())
                    // TODO Consider filtering extensions that aren't relevant to resumed sessions
                    .setServerExtensions(this.serverExtensions)
                    .build();

                this.tlsSession = TlsUtils.importSession(securityParameters.getSessionID(), this.sessionParameters);
            }
            else
            {
                securityParameters.localCertificate = sessionParameters.getLocalCertificate();
                securityParameters.peerCertificate = sessionParameters.getPeerCertificate();
                securityParameters.pskIdentity = sessionParameters.getPSKIdentity();
                securityParameters.srpIdentity = sessionParameters.getSRPIdentity();
            }

            context.handshakeComplete(getPeer(), this.tlsSession);
        }
        finally
        {
            cleanupHandshake();
        }
    }

    public func processRecord(protocol: Int16, buf: Array<Int8>, off: Int64, len: Int64) {
    // * Have a look at the protocol type, and add it to the correct queue.
    // switch (protocol)        {
        case ContentType.alert:
        {
            alertQueue.addData(buf, off, len);
            processAlertQueue();
            break;
        }
        case ContentType.application_data:
        {
            if (!appDataReady)
            {
                throw new TlsFatalAlert(AlertDescription.unexpected_message);
            }
            applicationDataQueue.addData(buf, off, len);
//            processApplicationDataQueue();
            break;
        }
        case ContentType.change_cipher_spec:
        {
            processChangeCipherSpec(buf, off, len);
            break;
        }
        case ContentType.handshake:
        {
            if (handshakeQueue.available() > 0)
            {
                handshakeQueue.addData(buf, off, len);
                processHandshakeQueue(handshakeQueue);
            }
            else
            {
                ByteQueue tmpQueue = new ByteQueue(buf, off, len);
                processHandshakeQueue(tmpQueue);
                int remaining = tmpQueue.available();
                if (remaining > 0)
                {
                    handshakeQueue.addData(buf, off + len - remaining, remaining);
                }
            }
            break;
        }
//        case ContentType.heartbeat:
//        {
//            if (!appDataReady)
//            {
//                throw new TlsFatalAlert(AlertDescription.unexpected_message);
//            }
//            // TODO[RFC 6520]
////            heartbeatQueue.addData(buf, off, len);
////            processHeartbeatQueue();
//            break;
//        }
        default:
            throw new TlsFatalAlert(AlertDescription.unexpected_message);
        }
    }

    public func processHandshakeQueue(queue: ByteQueue) {
    // * We need the first 4 bytes, they contain type and length of the message.
    // while (queue.available() >= 4)        {
            int header = queue.readInt32();

            short type = (short)(header >>> 24);
            if (!HandshakeType.isRecognized(type))
            {
                throw new TlsFatalAlert(AlertDescription.unexpected_message,
                    "Handshake message of unrecognized type: " + type);
            }

            int length = header & 0x00FFFFFF;
            if (length > maxHandshakeMessageSize)
            {
                throw new TlsFatalAlert(AlertDescription.internal_error,
                    "Handshake message length exceeds the maximum: " + HandshakeType.getText(type) + ", " + length
                        + " > " + maxHandshakeMessageSize);
            }

            int totalLength = 4 + length;
            if (queue.available() < totalLength)
            {
                // Not enough bytes in the buffer to read the full message.
                break;
            }

            /*
             * Check ChangeCipherSpec status
             */
            switch (type)
            {
            case HandshakeType.hello_request:
                break;

            default:
            {
                ProtocolVersion negotiatedVersion = getContext().getServerVersion();
                if (null != negotiatedVersion && TlsUtils.isTLSv13(negotiatedVersion))
                {
                    break;
                }

                checkReceivedChangeCipherSpec(HandshakeType.finished == type);
                break;
            }
            }

            HandshakeMessageInput buf = queue.readHandshakeMessage(totalLength);

            switch (type)
            {
            /*
             * These message types aren't included in the transcript.
             */
            case HandshakeType.hello_request:
            case HandshakeType.key_update:
                break;

            /*
             * Not included in the transcript for (D)TLS 1.3+
             */
            case HandshakeType.new_session_ticket:
            {
                ProtocolVersion negotiatedVersion = getContext().getServerVersion();
                if (null != negotiatedVersion && !TlsUtils.isTLSv13(negotiatedVersion))
                {
                    buf.updateHash(handshakeHash);
                }

                break;
            }

            /*
             * These message types are deferred to the handler to explicitly update the transcript.
             */
            case HandshakeType.certificate_verify:
            case HandshakeType.client_hello:
            case HandshakeType.finished:
            case HandshakeType.server_hello:
                break;

            /*
             * For all others we automatically update the transcript immediately. 
             */
            default:
            {
                buf.updateHash(handshakeHash);
                break;
            }
            }

            buf.skip(4);

            handleHandshakeMessage(type, buf);
        }
    }

    public func processAlertQueue() {
    while (alertQueue.available() >= 2)        {
            /*
             * An alert is always 2 bytes. Read the alert.
             */
            byte[] alert = alertQueue.removeData(2, 0);
            short alertLevel = alert[0];
            short alertDescription = alert[1];

            handleAlertMessage(alertLevel, alertDescription) {
    }
    }

    public func processChangeCipherSpec(buf: Array<Int8>, off: Int64, len: Int64) {
    let negotiatedVersion: ProtocolVersion = getContext().getServerVersion()
    if (null == negotiatedVersion || TlsUtils.isTLSv13(negotiatedVersion))        {
            // See RFC 8446 D.4.
            throw new TlsFatalAlert(AlertDescription.unexpected_message) {
    }
    for (i in 0..len) {
        let message: Int16 = TlsUtils.readUint8(buf, off + i)
        if (message != ChangeCipherSpec.change_cipher_spec)            {
                throw new TlsFatalAlert(AlertDescription.decode_error) {
        }
        if (this.receivedChangeCipherSpec                || alertQueue.available() > 0                || handshakeQueue.available() > 0)            {
                throw new TlsFatalAlert(AlertDescription.unexpected_message) {
        }
        recordStream.notifyChangeCipherSpecReceived()
        this.receivedChangeCipherSpec = true
        handleChangeCipherSpecMessage()
    }
    }

    public func applicationDataAvailable(): Int64 {
    return applicationDataQueue.available()
    }

    public func readApplicationData(buf: Array<Int8>, off: Int64, len: Int64): Int64 {
    // TODO Use method once available in bc-fips-java
    //        Streams.validateBufferArguments(buf, off, len);
    ips-java        {
            if (buf == null)
            {
                throw new NullPointerException();
            }
            int available = buf.size - off;
            int remaining = available - len;
            if ((off | len | available | remaining) < 0)
            {
                throw new IndexOutOfBoundsException();
            }
        }
    if (!appDataReady)        {
            throw new IllegalStateException("Cannot read application data until initial handshake completed.") {
    }
    if (len < 1)        {
            return 0;
        }        while (applicationDataQueue.available() < 1)        {
            if (this.closed)
            {
                if (this.failed)
                {
                    throw new IOException("Cannot read application data on failed TLS connection");
                }
                return -1;
            }

            /*
             * NOTE: Only called more than once when empty records are received, so no special
             * InterruptedIOException handling is necessary.
             */
            safeReadRecord() {
    }
    len = min(len, applicationDataQueue.available())
    applicationDataQueue.removeData(buf, off, len, 0)
    return len
    }

    public func safePreviewRecordHeader(recordHeader: Array<Int8>): RecordPreview {
    try        {
            return recordStream.previewRecordHeader(recordHeader);
        }
    catch (TlsFatalAlert e)        {
            handleException(e.getAlertDescription(), "Failed to read record", e);
            throw e;
        }
    catch (IOException e)        {
            handleException(AlertDescription.internal_error, "Failed to read record", e);
            throw e;
        }
    catch (RuntimeException e)        {
            handleException(AlertDescription.internal_error, "Failed to read record", e);
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

    public func safeReadRecord() {
    try        {
            if (recordStream.readRecord())
            {
                return;
            }

            if (!appDataReady)
            {
                throw new TlsFatalAlert(AlertDescription.handshake_failure);
            }

            if (!getPeer().requiresCloseNotify())
            {
                handleClose(false);
                return;
            }
        }
    catch (TlsFatalAlertReceived e)        {
//            assert isFailed();
            throw e;
        }
    catch (TlsFatalAlert e)        {
            handleException(e.getAlertDescription(), "Failed to read record", e);
            throw e;
        }
    catch (IOException e)        {
            handleException(AlertDescription.internal_error, "Failed to read record", e);
            throw e;
        }
    catch (RuntimeException e)        {
            handleException(AlertDescription.internal_error, "Failed to read record", e);
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    handleFailure()
    throw TlsNoCloseNotifyException()
    }

    public func safeReadFullRecord(input: Array<Int8>, inputOff: Int64, inputLen: Int64): Bool {
    try        {
            return recordStream.readFullRecord(input, inputOff, inputLen);
        }
    catch (TlsFatalAlertReceived e)        {
//            assert isFailed();
            throw e;
        }
    catch (TlsFatalAlert e)        {
            handleException(e.getAlertDescription(), "Failed to process record", e);
            throw e;
        }
    catch (IOException e)        {
            handleException(AlertDescription.internal_error, "Failed to process record", e);
            throw e;
        }
    catch (RuntimeException e)        {
            handleException(AlertDescription.internal_error, "Failed to process record", e);
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

    public func safeWriteRecord(type: Int16, buf: Array<Int8>, offset: Int64, len: Int64) {
    try        {
            writeRecord(type, buf, offset, len);
        }
    catch (TlsFatalAlert e)        {
            handleException(e.getAlertDescription(), "Failed to write record", e);
            throw e;
        }
    catch (IOException e)        {
            handleException(AlertDescription.internal_error, "Failed to write record", e);
            throw e;
        }
    catch (RuntimeException e)        {
            handleException(AlertDescription.internal_error, "Failed to write record", e);
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

    public func writeRecord(type: Int16, buf: Array<Int8>, off: Int64, len: Int64) {
    recordStream.writeRecord(type, buf, off, len)
    }

    public func writeApplicationData(buf: Array<Int8>, off: Int64, len: Int64) {
    // TODO Use method once available in bc-fips-java
    //      Streams.validateBufferArguments(buf, off, len);
    ips-java        {
            if (buf == null)
            {
                throw new NullPointerException();
            }
            int available = buf.size - off;
            int remaining = available - len;
            if ((off | len | available | remaining) < 0)
            {
                throw new IndexOutOfBoundsException();
            }
        }
    if (!appDataReady)        {
            throw new IllegalStateException("Cannot write application data until initial handshake completed.") {
    }
    synchronized (recordWriteLock)        {
            while (len > 0)
            {
                if (closed)
                {
                    throw new IOException("Cannot write application data on closed/failed TLS connection");
                }

                /*
                 * RFC 5246 6.2.1. Zero-length fragments of Application data MAY be sent as they are
                 * potentially useful as a traffic analysis countermeasure.
                 * 
                 * NOTE: Actually, implementations appear to have settled on 1/n-1 record splitting.
                 */
                if (appDataSplitEnabled)
                {
                    /*
                     * Protect against known IV attack!
                     * 
                     * DO NOT REMOVE THIS CODE, EXCEPT YOU KNOW EXACTLY WHAT YOU ARE DOING HERE.
                     */
                    switch (appDataSplitMode)
                    {
                    case ADS_MODE_0_N_FIRSTONLY:
                    {
                        this.appDataSplitEnabled = false;
                        // NB: Fall through to next case label
                    }
                    case ADS_MODE_0_N:
                    {
                        safeWriteRecord(ContentType.application_data, TlsUtils.EMPTY_BYTES, 0, 0);
                        break;
                    }
                    case ADS_MODE_1_Nsub1:
                    default:
                    {
                        if (len > 1)
                        {
                            safeWriteRecord(ContentType.application_data, buf, off, 1);
                            ++off;
                            --len;
                        }
                        break;
                    }
                    }
                }
                else if (keyUpdateEnabled)
                {
                    if (keyUpdatePendingSend)
                    {
                        send13KeyUpdate(false);
                    }
                    else if (recordStream.needsKeyUpdate())
                    {
                        send13KeyUpdate(true);
                    }
                }

                // Fragment data according to the current fragment limit.
                int toWrite = min(len, recordStream.getPlaintextLimit());
                safeWriteRecord(ContentType.application_data, buf, off, toWrite);
                off += toWrite;
                len -= toWrite;
            }
        }
    }

    public func getAppDataSplitMode(): Int64 {
    return appDataSplitMode
    }

    public func setAppDataSplitMode(appDataSplitMode: Int64) {
    if (appDataSplitMode < ADS_MODE_1_Nsub1 ||            appDataSplitMode > ADS_MODE_0_N_FIRSTONLY)        {
            throw new IllegalArgumentException("Illegal appDataSplitMode mode: " + appDataSplitMode) {
    }
    this.appDataSplitMode = appDataSplitMode
    }

    public func isResumableHandshake(): Bool {
    return resumableHandshake
    }

    public func setResumableHandshake(resumableHandshake: Bool) {
    this.resumableHandshake = resumableHandshake
    }

    public func getOutputStream(): OutputStream {
    if (!blocking)        {
            throw new IllegalStateException("Cannot use OutputStream in non-blocking mode! Use offerOutput() instead.") {
    }
    return this.tlsOutputStream
    }

    public func getInputStream(): InputStream {
    if (!blocking)        {
            throw new IllegalStateException("Cannot use InputStream in non-blocking mode! Use offerInput() instead.") {
    }
    return this.tlsInputStream
    }

    public func closeInput() {
    if (blocking)        {
            throw new IllegalStateException("Cannot use closeInput() in blocking mode!") {
    }
    if (closed) {
        return
    }
    if (inputBuffers.available() > 0)        {
            throw new EOFException() {
    }
    if (!appDataReady)        {
            throw new TlsFatalAlert(AlertDescription.handshake_failure) {
    }
    if (!getPeer().requiresCloseNotify())        {
            handleClose(false) {
        ;
            return
    }
    handleFailure()
    throw TlsNoCloseNotifyException()
    }

    public func previewInputRecord(recordHeader: Array<Int8>): RecordPreview {
    if (blocking)        {
            throw new IllegalStateException("Cannot use previewInputRecord() in blocking mode!") {
    }
    if (inputBuffers.available() != 0)        {
            throw new IllegalStateException("Can only use previewInputRecord() for record-aligned input.") {
    }
    if (closed)        {
            throw new IOException("Connection is closed, cannot accept any more input") {
    }
    return safePreviewRecordHeader(recordHeader)
    }

    public func previewOutputRecord(): Int64 {
    if (blocking)        {
            throw new IllegalStateException("Cannot use previewOutputRecord() in blocking mode!") {
    }
    let buffer: ByteQueue = outputBuffer.getBuffer()
    let available: Int64 = buffer.available()
    if (available < 1) {
        return 0
    }
    if (available >= RecordFormat.FRAGMENT_OFFSET)        {
            int length = buffer.readUint16(RecordFormat.LENGTH_OFFSET);
            int recordSize = RecordFormat.FRAGMENT_OFFSET + length;

            if (available >= recordSize) {
        return recordSize;
            }
    }
    throw new IllegalStateException("Can only use previewOutputRecord() for record-aligned output.")
    }

    public func offerInput(input: Array<Int8>) {
    offerInput(input, 0, input.size)
    }

    public func getApplicationDataLimit(): Int64 {
    return recordStream.getPlaintextLimit()
    }

    public func getAvailableInputBytes(): Int64 {
    if (blocking)        {
            throw new IllegalStateException("Cannot use getAvailableInputBytes() in blocking mode! Use getInputStream().available() instead.") {
    }
    return applicationDataAvailable()
    }

    public func readInput(buffer: Array<Int8>, offset: Int64, length: Int64): Int64 {
    if (blocking)        {
            throw new IllegalStateException("Cannot use readInput() in blocking mode! Use getInputStream() instead.") {
    }
    length = min(length, applicationDataQueue.available())
    if (length < 1) {
        return 0
    }
    applicationDataQueue.removeData(buffer, offset, length, 0)
    return length
    }

    public func getAvailableOutputBytes(): Int64 {
    if (blocking)        {
            throw new IllegalStateException("Cannot use getAvailableOutputBytes() in blocking mode! Use getOutputStream() instead.") {
    }
    return outputBuffer.getBuffer().available()
    }

    public func readOutput(buffer: Array<Int8>, offset: Int64, length: Int64): Int64 {
    if (blocking)        {
            throw new IllegalStateException("Cannot use readOutput() in blocking mode! Use getOutputStream() instead.") {
    }
    let bytesToRead: Int64 = min(getAvailableOutputBytes(), length)
    outputBuffer.getBuffer().removeData(buffer, offset, bytesToRead, 0)
    return bytesToRead
    }

    public func establishSession(sessionToResume: TlsSession): Bool {
    this.tlsSession = null
    this.sessionParameters = null
    this.sessionMasterSecret = null
    if (null == sessionToResume || !sessionToResume.isResumable()) {
        return false
    }
    let sessionParameters: SessionParameters = sessionToResume.exportSessionParameters()
    if (null == sessionParameters) {
        return false
    }
    let sessionVersion: ProtocolVersion = sessionParameters.getNegotiatedVersion()
    if (null == sessionVersion || !sessionVersion.isTLS()) {
        return false
    }
    if (!TlsUtils.isExtendedMasterSecretOptional(sessionVersion))        {
            if (sessionParameters.isExtendedMasterSecret() == sessionVersion.isSSL()) {
        return false;
            }
    }
    let crypto: TlsCrypto = getContext().getCrypto()
    let sessionMasterSecret: TlsSecret = TlsUtils.getSessionMasterSecret(crypto, sessionParameters.getMasterSecret())
    if (null == sessionMasterSecret) {
        return false
    }
    this.tlsSession = sessionToResume
    this.sessionParameters = sessionParameters
    this.sessionMasterSecret = sessionMasterSecret
    return true
    }

    public func cancelSession() {
    if (this.sessionMasterSecret != null)        {
            this.sessionMasterSecret.destroy() {
        ;
            this.sessionMasterSecret = null
    }
    if (this.sessionParameters != null)        {
            this.sessionParameters.clear() {
        ;
            this.sessionParameters = null
    }
    this.tlsSession = null
    }

    public func invalidateSession() {
    if (this.tlsSession != null)        {
            this.tlsSession.invalidate() {
    }
    cancelSession()
    }

    public func processFinishedMessage(buf: ByteArrayInputStream) {
    let context: TlsContext = getContext()
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let isServerContext: Bool = context.isServer()
    let verify_data: Array<Int8> = TlsUtils.readFully(securityParameters.getVerifyDataLength(), buf)
    assertEmpty(buf)
    let expected_verify_data: Array<Int8> = TlsUtils.calculateVerifyData(context, handshakeHash, !isServerContext)
    // * Compare both checksums.
    // if (!Arrays.constantTimeAreEqual(expected_verify_data, verify_data))        {
            /*
             * Wrong checksum in the finished message.
             */
            throw new TlsFatalAlert(AlertDescription.decrypt_error);
        }
    securityParameters.peerVerifyData = expected_verify_data
    if (!securityParameters.isResumedSession() || securityParameters.isExtendedMasterSecret())        {
            if (null == securityParameters.getLocalVerifyData()) {
        securityParameters.tlsUnique = expected_verify_data;
            }
    }
    }

    public func process13FinishedMessage(buf: ByteArrayInputStream) {
    let context: TlsContext = getContext()
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let isServerContext: Bool = context.isServer()
    let verify_data: Array<Int8> = TlsUtils.readFully(securityParameters.getVerifyDataLength(), buf)
    assertEmpty(buf)
    let expected_verify_data: Array<Int8> = TlsUtils.calculateVerifyData(context, handshakeHash, !isServerContext)
    // * Compare both checksums.
    // if (!Arrays.constantTimeAreEqual(expected_verify_data, verify_data))        {
            /*
             * Wrong checksum in the finished message.
             */
            throw new TlsFatalAlert(AlertDescription.decrypt_error);
        }
    securityParameters.peerVerifyData = expected_verify_data
    securityParameters.tlsUnique = null
    }

    public func raiseAlertFatal(alertDescription: Int16, message: String, cause: Error) {
    getPeer().notifyAlertRaised(AlertLevel.fatal, alertDescription, message, cause)
    let alert: Array<Int8> = [AlertLevel.fatal.toInt8(), alertDescription.toInt8()]
    try        {
            writeRecord(ContentType.alert, alert, 0, 2);
        }
    catch (Exception e)        {
            // We are already processing an exception, so just ignore this
        }
    }

    public func raiseAlertWarning(alertDescription: Int16, message: String) {
    getPeer().notifyAlertRaised(AlertLevel.warning, alertDescription, message, null)
    let alert: Array<Int8> = [AlertLevel.warning.toInt8(), alertDescription.toInt8()]
    safeWriteRecord(ContentType.alert, alert, 0, 2)
    }

    public func receive13KeyUpdate(buf: ByteArrayInputStream) {
    // TODO[tls13] This is interesting enough to notify the TlsPeer for possible logging/vetting
    /vetting        if (!(appDataReady && keyUpdateEnabled))        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message);
        }
    let requestUpdate: Int16 = TlsUtils.readUint8(buf)
    assertEmpty(buf)
    if (!KeyUpdateRequest.isValid(requestUpdate))        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    let updateRequested: Bool = (KeyUpdateRequest.update_requested == requestUpdate)
    TlsUtils.update13TrafficSecretPeer(getContext())
    recordStream.notifyKeyUpdateReceived()
    //        this.keyUpdatePendingReceive &= updateRequested;
    this.keyUpdatePendingSend |= updateRequested
    }

    public func sendCertificateMessage(certificate: Certificate, endPointHash: OutputStream) {
    let context: TlsContext = getContext()
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    if (null != securityParameters.getLocalCertificate())        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    if (null == certificate) {
        certificate = Certificate.EMPTY_CHAIN
    }
    if (certificate.size == 0 && !context.isServer() && securityParameters.getNegotiatedVersion().isSSL())        {
            String message = "SSLv3 client didn't provide credentials";
            raiseAlertWarning(AlertDescription.no_certificate, message) {
    }
    else        {
            HandshakeMessageOutput message = new HandshakeMessageOutput(HandshakeType.certificate);
            certificate.encode(context, message, endPointHash);
            message.send(this);
        }
    securityParameters.localCertificate = certificate
    }

    public func send13CertificateMessage(certificate: Certificate) {
    if (null == certificate)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let context: TlsContext = getContext()
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    if (null != securityParameters.getLocalCertificate())        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let message: HandshakeMessageOutput = HandshakeMessageOutput(HandshakeType.certificate)
    certificate.encode(context, message, null)
    message.send(this)
    securityParameters.localCertificate = certificate
    }

    public func send13CertificateVerifyMessage(certificateVerify: DigitallySigned) {
    let message: HandshakeMessageOutput = HandshakeMessageOutput(HandshakeType.certificate_verify)
    certificateVerify.encode(message)
    message.send(this)
    }

    public func sendChangeCipherSpec() {
    sendChangeCipherSpecMessage()
    recordStream.enablePendingCipherWrite()
    }

    public func sendChangeCipherSpecMessage() {
    let message: Array<Int8> = [1]
    safeWriteRecord(ContentType.change_cipher_spec, message, 0, message.size)
    }

    public func sendFinishedMessage() {
    let context: TlsContext = getContext()
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let isServerContext: Bool = context.isServer()
    let verify_data: Array<Int8> = TlsUtils.calculateVerifyData(context, handshakeHash, isServerContext)
    securityParameters.localVerifyData = verify_data
    if (!securityParameters.isResumedSession() || securityParameters.isExtendedMasterSecret())        {
            if (null == securityParameters.getPeerVerifyData()) {
        securityParameters.tlsUnique = verify_data;
            }
    }
    HandshakeMessageOutput.send(this, HandshakeType.finished, verify_data)
    }

    public func send13FinishedMessage() {
    let context: TlsContext = getContext()
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let isServerContext: Bool = context.isServer()
    let verify_data: Array<Int8> = TlsUtils.calculateVerifyData(context, handshakeHash, isServerContext)
    securityParameters.localVerifyData = verify_data
    securityParameters.tlsUnique = null
    HandshakeMessageOutput.send(this, HandshakeType.finished, verify_data)
    }

    public func send13KeyUpdate(updateRequested: Bool) {
    // TODO[tls13] This is interesting enough to notify the TlsPeer for possible logging/vetting
    /vetting        if (!(appDataReady && keyUpdateEnabled))        {
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    let requestUpdate: Int16 = (if(updateRequested) { KeyUpdateRequest.update_requested } else { KeyUpdateRequest.update_not_requested })
    HandshakeMessageOutput.send(this, HandshakeType.key_update, TlsUtils.encodeUint8(requestUpdate))
    TlsUtils.update13TrafficSecretLocal(getContext())
    recordStream.notifyKeyUpdateSent()
    //        this.keyUpdatePendingReceive |= updateRequested;
    this.keyUpdatePendingSend &= updateRequested
    }

    public func sendSupplementalDataMessage(supplementalData: Vector) {
    let message: HandshakeMessageOutput = HandshakeMessageOutput(HandshakeType.supplemental_data)
    writeSupplementalData(message, supplementalData)
    message.send(this)
    }

    public func close() {
    handleClose(true)
    }

    public func flush() {
    }

    public func isClosed(): Bool {
    return closed
    }

    public func isConnected(): Bool {
    if (closed) {
        return false
    }
    let context: AbstractTlsContext = getContextAdmin()
    return null != context && context.isConnected()
    }

    public func isFailed(): Bool {
    return failed
    }

    public func isHandshaking(): Bool {
    if (closed) {
        return false
    }
    let context: AbstractTlsContext = getContextAdmin()
    return null != context && context.isHandshaking()
    }

    public func processMaxFragmentLengthExtension(clientExtensions: Hashtable, serverExtensions: Hashtable, alertDescription: Int16): Int16 {
    return TlsUtils.processMaxFragmentLengthExtension(clientExtensions, serverExtensions, alertDescription)
    }

    public func refuseRenegotiation() {
    // * RFC 5746 4.5 SSLv3 clients [..] SHOULD use a fatal handshake_failure alert.
    // if (TlsUtils.isSSL(getContext()))        {
            throw new TlsFatalAlert(AlertDescription.handshake_failure);
        }
    raiseAlertWarning(AlertDescription.no_renegotiation, "Renegotiation not supported")
    }

    static public func assertEmpty(buf: ByteArrayInputStream) {
    if (buf.available() > 0)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    }

    static public func createRandomBlock(useGMTUnixTime: Bool, context: TlsContext): Array<Int8> {
    let result: Array<Int8> = context.getNonceGenerator().generateNonce(32)
    if (useGMTUnixTime)        {
            TlsUtils.writeGMTUnixTime(result, 0) {
    }
    return result
    }

    static public func createRenegotiationInfo(renegotiated_connection: Array<Int8>): Array<Int8> {
    return TlsUtils.encodeOpaque8(renegotiated_connection)
    }

    static public func establishMasterSecret(context: TlsContext, keyExchange: TlsKeyExchange) {
    let preMasterSecret: TlsSecret = keyExchange.generatePreMasterSecret()
    if (preMasterSecret == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    try        {
            context.getSecurityParametersHandshake().masterSecret = TlsUtils.calculateMasterSecret(context, preMasterSecret);
        }
    finally        {
            /*
             * RFC 2246 8.1. The pre_master_secret should be deleted from memory once the
             * master_secret has been computed.
             */
            preMasterSecret.destroy();
        }
    }

    static public func readExtensions(input: ByteArrayInputStream): Hashtable {
    if (input.available() < 1) {
        return null
    }
    let extBytes: Array<Int8> = TlsUtils.readOpaque16(input)
    assertEmpty(input)
    return readExtensionsData(extBytes)
    }

    static public func readExtensionsData(extBytes: Array<Int8>): Hashtable {
    // Integer -> byte[]
    > byte[]        Hashtable extensions = new Hashtable()
    if (extBytes.size > 0)        {
            ByteArrayInputStream buf = new ByteArrayInputStream(extBytes);

            do
            {
                int extension_type = TlsUtils.readUint16(buf);
                byte[] extension_data = TlsUtils.readOpaque16(buf);

                /*
                 * RFC 3546 2.3 There MUST NOT be more than one extension of the same type.
                 */
                if (null != extensions.put(extension_type, extension_data))
                {
                    throw new TlsFatalAlert(AlertDescription.illegal_parameter,
                        "Repeated extension: " + ExtensionType.getText(extension_type));
                }
            }
            while (buf.available() > 0) {
    }
    return extensions
    }

    static public func readExtensionsData13(handshakeType: Int64, extBytes: Array<Int8>): Hashtable {
    // Integer -> byte[]
    > byte[]        Hashtable extensions = new Hashtable()
    if (extBytes.size > 0)        {
            ByteArrayInputStream buf = new ByteArrayInputStream(extBytes);

            do
            {
                int extension_type = TlsUtils.readUint16(buf);

                if (!TlsUtils.isPermittedExtensionType13(handshakeType, extension_type))
                {
                    throw new TlsFatalAlert(AlertDescription.illegal_parameter,
                        "Invalid extension: " + ExtensionType.getText(extension_type));
                }

                byte[] extension_data = TlsUtils.readOpaque16(buf);

                /*
                 * RFC 3546 2.3 There MUST NOT be more than one extension of the same type.
                 */
                if (null != extensions.put(extension_type, extension_data))
                {
                    throw new TlsFatalAlert(AlertDescription.illegal_parameter,
                        "Repeated extension: " + ExtensionType.getText(extension_type));
                }
            }
            while (buf.available() > 0) {
    }
    return extensions
    }

    static public func readExtensionsDataClientHello(extBytes: Array<Int8>): Hashtable {
    // * TODO[tls13] We are currently allowing any extensions to appear in ClientHello. It is
         * somewhat complicated to restrict what can appear based on the specific set of versions
         * the client is offering, and anyway could be fragile since clients may take a
         * "kitchen sink" approach to adding extensions independently of the offered versions.
    // Integer -> byte[]
    // -> byte[]        Hashtable extensions = new Hashtable();
    if (extBytes.size > 0)        {
            ByteArrayInputStream buf = new ByteArrayInputStream(extBytes);

            int extension_type = -1;
            boolean pre_shared_key_found = false;

            do
            {
                extension_type = TlsUtils.readUint16(buf);
                byte[] extension_data = TlsUtils.readOpaque16(buf);

                /*
                 * RFC 3546 2.3 There MUST NOT be more than one extension of the same type.
                 */
                if (null != extensions.put(extension_type, extension_data))
                {
                    throw new TlsFatalAlert(AlertDescription.illegal_parameter,
                        "Repeated extension: " + ExtensionType.getText(extension_type));
                }

                pre_shared_key_found |= (ExtensionType.pre_shared_key == extension_type);
            }
            while (buf.available() > 0);

            if (pre_shared_key_found && (ExtensionType.pre_shared_key != extension_type))
            {
                throw new TlsFatalAlert(AlertDescription.illegal_parameter,
                    "'pre_shared_key' MUST be last in ClientHello") {
        ;
            }
    }
    return extensions
    }

    static public func readSupplementalDataMessage(input: ByteArrayInputStream): Vector {
    let supp_data: Array<Int8> = TlsUtils.readOpaque24(input, 1)
    assertEmpty(input)
    let buf: ByteArrayInputStream = ByteArrayInputStream(supp_data)
    let supplementalData: Vector = Vector()
    while (buf.available() > 0)        {
            int supp_data_type = TlsUtils.readUint16(buf);
            byte[] data = TlsUtils.readOpaque16(buf);

            supplementalData.addElement(new SupplementalDataEntry(supp_data_type, data)) {
    }
    return supplementalData
    }

    static public func writeExtensions(output: OutputStream, extensions: Hashtable) {
    writeExtensions(output, extensions, 0)
    }

    static public func writeExtensionsData(extensions: Hashtable): Array<Int8> {
    return writeExtensionsData(extensions, 0)
    }

    static public func writePreSharedKeyExtension(output: OutputStream, extensions: Hashtable, bindersSize: Int64) {
    let extension_data: Array<Int8> = (extensions[TlsExtensionsUtils.EXT_pre_shared_key] as Array<Int8>)
    if (null != extension_data)        {
            TlsUtils.checkUint16(ExtensionType.pre_shared_key);
            TlsUtils.writeUint16(ExtensionType.pre_shared_key, output);

            int lengthWithBinders = extension_data.size + bindersSize;
            TlsUtils.checkUint16(lengthWithBinders);
            TlsUtils.writeUint16(lengthWithBinders, output);
            output.write(extension_data) {
    }
    }

    static public func writeSelectedExtensions(output: OutputStream, extensions: Hashtable, selectEmpty: Bool) {
    let keys: Enumeration = extensions.keys()
    while (keys.hasMoreElements())        {
            Integer key = (Integer)keys.nextElement();
            int extension_type = key.intValue();

            // NOTE: Must be last; handled by 'writePreSharedKeyExtension'
            if (ExtensionType.pre_shared_key == extension_type)
            {
                continue;
            }

            byte[] extension_data = (byte[])extensions[key];

            if (selectEmpty == (extension_data.size == 0))
            {
                TlsUtils.checkUint16(extension_type);
                TlsUtils.writeUint16(extension_type, output);
                TlsUtils.writeOpaque16(extension_data, output) {
        }
    }
    }

    static public func writeSupplementalData(output: OutputStream, supplementalData: Vector) {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    for (i in 0..supplementalData.size) {
        let entry: SupplementalDataEntry = (supplementalData.elementAt(i) as SupplementalDataEntry)
        let supp_data_type: Int64 = entry.getDataType()
        TlsUtils.checkUint16(supp_data_type)
        TlsUtils.writeUint16(supp_data_type, buf)
        TlsUtils.writeOpaque16(entry.getData(), buf)
    }
    let supp_data: Array<Int8> = buf.toByteArray()
    TlsUtils.writeOpaque24(supp_data, output)
    }

}