// HeartbeatMessage.cj — 自动翻译
// 源: org.bouncycastle.tls.HeartbeatMessage
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io

class HeartbeatMessage {

    static public func create(context: TlsContext, type: Int16, payload: Array<Int8>): HeartbeatMessage {
    return create(context, type, payload, 16)
    }

    public func getPaddingLength(): Int64 {
    // * RFC 6520 4. The padding of a received HeartbeatMessage message MUST be ignored
    // return padding.length;
    }

    public func getPayload(): Array<Int8> {
    return payload
    }

    public func getType(): Int16 {
    return type
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint8(type, output)
    TlsUtils.checkUint16(payload.size)
    TlsUtils.writeUint16(payload.size, output)
    output.write(payload)
    output.write(padding)
    }

    static public func parse(input: InputStream): HeartbeatMessage {
    let type: Int16 = TlsUtils.readUint8(input)
    if (!HeartbeatMessageType.isValid(type))        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    let payload_length: Int64 = TlsUtils.readUint16(input)
    let buf: PayloadBuffer = PayloadBuffer()
    Streams.pipeAll(input, buf)
    let payload: Array<Int8> = buf.getPayload(payload_length)
    if (null == payload) {
        // * RFC 6520 4. If the payload_length of a received HeartbeatMessage is too large, the
             * received HeartbeatMessage MUST be discarded silently.
             */
            return null;
    }
    let padding: Array<Int8> = buf.getPadding(payload_length)
    return HeartbeatMessage(type, payload, padding)
    }

}