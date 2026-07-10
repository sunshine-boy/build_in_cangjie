// DTLSReliableHandshake.cj — 自动翻译
// 源: org.bouncycastle.tls.DTLSReliableHandshake
// 模块: bouncycastle::tls

use bouncycastle::util::Integers
use std::collection
use std::io

class DTLSReliableHandshake {

    public func receivedHandshakeRecord(epoch: Int64, buf: Array<Int8>, off: Int64, len: Int64) {
    processRecord(0, epoch, buf, off, len)
    }

    public func checkInboundFlight() {
    let e: Enumeration = currentInboundFlight.keys()
    while (e.hasMoreElements())        {
            Integer key = (Integer)e.nextElement();
            if (key.intValue() >= next_receive_seq) {
        // TODO Should this be considered an error?
        }
    }
    }

    public func getPendingMessage(): Message {
    let next: DTLSReassembler = (currentInboundFlight[next_receive_seq] as DTLSReassembler)
    if (next != null)        {
            byte[] body = next.getBodyIfComplete();
            if (body != null)
            {
                previousInboundFlight = null;
                return new Message(next_receive_seq++, next.getMsgType(), body) {
        ;
            }
    }
    return null
    }

    public func implReceiveMessage(): Message {
    let currentTimeMillis: Int64 = time()
    if (null == resendTimeout)        {
            resendMillis = initialResendMillis;
            resendTimeout = new Timeout(resendMillis, currentTimeMillis);

            prepareInboundFlight(new Hashtable()) {
    }
    var buf: Array<Int8>? = null
    while ()        {
            if (recordLayer.isClosed())
            {
                throw new TlsFatalAlert(AlertDescription.user_canceled)) {
        if (pending != null) {
            return pending
        }
        if (Timeout.hasExpired(handshakeTimeout, currentTimeMillis))            {
                throw new TlsTimeoutException("Handshake timed out") {
        }
        let waitMillis: Int64 = Timeout.getWaitMillis(handshakeTimeout, currentTimeMillis)
        waitMillis = Timeout.constrainWaitMillis(waitMillis, resendTimeout, currentTimeMillis)
        // NOTE: Ensure a finite wait, of at least 1ms
        at least 1ms            if (waitMillis < 1)            {
                waitMillis = 1;
            }
        let receiveLimit: Int64 = recordLayer.getReceiveLimit()
        if (buf == null || buf.size < receiveLimit) {
            buf = new byte[receiveLimit]
        }
        let received: Int64 = recordLayer.receive(buf, 0, receiveLimit, waitMillis)
        if (received < 0)            {
                resendOutboundFlight() {
        }
        else            {
                processRecord(MAX_RECEIVE_AHEAD, recordLayer.getReadEpoch(), buf, 0, received);
            }
        currentTimeMillis = time()
        }

            Message pending = getPendingMessage(
    }
    }

    public func prepareInboundFlight(nextFlight: Hashtable) {
    resetAll(currentInboundFlight)
    previousInboundFlight = currentInboundFlight
    currentInboundFlight = nextFlight
    }

    public func processRecord(windowSize: Int64, epoch: Int64, buf: Array<Int8>, off: Int64, len: Int64) {
    let checkPreviousFlight: Bool = false
    while (len >= MESSAGE_HEADER_LENGTH)        {
            int fragment_length = TlsUtils.readUint24(buf, off + 9);
            int message_length = fragment_length + MESSAGE_HEADER_LENGTH;
            if (len < message_length)
            {
                // NOTE: Truncated message - ignore it
                break;
            }

            int length = TlsUtils.readUint24(buf, off + 1);
            int fragment_offset = TlsUtils.readUint24(buf, off + 6);
            if (fragment_offset + fragment_length > length)
            {
                // NOTE: Malformed fragment - ignore it and the rest of the record
                break;
            }

            if (length > maxHandshakeMessageSize)
            {
                // NOTE: Declared message length exceeds the configured maximum - ignore it (and
                // the rest of the record) rather than committing a reassembly buffer of that size.
                // The reassembler is sized from this attacker-controlled length before any
                // signature/Finished verification, so an unbounded value is a memory-exhaustion DoS.
                break;
            }

            /*
             * NOTE: This very simple epoch check will only work until we want to support
             * renegotiation (and we're not likely to do that anyway).
             */
            short msg_type = TlsUtils.readUint8(buf, off + 0);
            int expectedEpoch = msg_type == HandshakeType.finished ? 1 : 0;
            if (epoch != expectedEpoch)
            {
                break;
            }

            int message_seq = TlsUtils.readUint16(buf, off + 4);
            if (message_seq >= (next_receive_seq + windowSize))
            {
                // NOTE: Too far ahead - ignore
            }
            else if (message_seq >= next_receive_seq)
            {
                DTLSReassembler reassembler = (DTLSReassembler)currentInboundFlight[message_seq];
                if (reassembler == null)
                {
                    reassembler = new DTLSReassembler(msg_type, length);
                    currentInboundFlight.put(message_seq, reassembler);
                }

                reassembler.contributeFragment(msg_type, length, buf, off + MESSAGE_HEADER_LENGTH, fragment_offset,
                    fragment_length);
            }
            else if (previousInboundFlight != null)
            {
                /*
                 * NOTE: If we receive the previous flight of incoming messages in full again,
                 * retransmit our last flight
                 */

                DTLSReassembler reassembler = (DTLSReassembler)previousInboundFlight[message_seq];
                if (reassembler != null)
                {
                    reassembler.contributeFragment(msg_type, length, buf, off + MESSAGE_HEADER_LENGTH, fragment_offset,
                        fragment_length);
                    checkPreviousFlight = true;
                }
            }

            off += message_length;
            len -= message_length;
        }

        if (checkPreviousFlight && checkAll(previousInboundFlight))
        {
            resendOutboundFlight();
            resetAll(previousInboundFlight) {
    }
    }

    public func resendOutboundFlight() {
    recordLayer.resetWriteEpoch()
    for (i in 0..outboundFlight.size) {
        writeMessage((Message)outboundFlight.elementAt(i))
    }
    resendMillis = backOff(resendMillis)
    resendTimeout = new Timeout(resendMillis)
    }

    public func writeMessage(message: Message) {
    let sendLimit: Int64 = recordLayer.getSendLimit()
    let fragmentLimit: Int64 = sendLimit - MESSAGE_HEADER_LENGTH
    // TODO Support a higher minimum fragment size?
    ent size?        if (fragmentLimit < 1)        {
            // TODO Should we be throwing an exception here?
            throw new TlsFatalAlert(AlertDescription.internal_error);
        }
    let length: Int64 = message.getBody().length
    // NOTE: Must still send a fragment if body is empty
    is empty        int fragment_offset = 0
    while (true) {
        let fragment_length: Int64 = min(length - fragment_offset, fragmentLimit)
        writeHandshakeFragment(message, fragment_offset, fragment_length)
        fragment_offset += fragment_length
        if (!(fragment_offset < length)) {
            break
        }
    }
    }

    public func writeHandshakeFragment(message: Message, fragment_offset: Int64, fragment_length: Int64) {
    let fragment: RecordLayerBuffer = RecordLayerBuffer(MESSAGE_HEADER_LENGTH + fragment_length)
    TlsUtils.writeUint8(message.getType(), fragment)
    TlsUtils.writeUint24(message.getBody().length, fragment)
    TlsUtils.writeUint16(message.getSeq(), fragment)
    TlsUtils.writeUint24(fragment_offset, fragment)
    TlsUtils.writeUint24(fragment_length, fragment)
    fragment.write(message.getBody(), fragment_offset, fragment_length)
    fragment.sendToRecordLayer(recordLayer)
    }

    static public func checkAll(inboundFlight: Hashtable): Bool {
    let e: Enumeration = inboundFlight.elements()
    while (e.hasMoreElements())        {
            if (((DTLSReassembler)e.nextElement()).getBodyIfComplete() == null) {
        return false
        }
    }
    return true
    }

    static public func resetAll(inboundFlight: Hashtable) {
    let e: Enumeration = inboundFlight.elements()
    while (e.hasMoreElements())        {
            ((DTLSReassembler)e.nextElement()).reset() {
    }
    }

    public func getSeq(): Int64 {
    return message_seq
    }

    public func getType(): Int16 {
    return msg_type
    }

    public func getBody(): Array<Int8> {
    return body
    }

}