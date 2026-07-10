// UDPTransport.cj — 自动翻译
// 源: org.bouncycastle.tls.UDPTransport
// 模块: bouncycastle::tls

use std::io
use std::net

class UDPTransport {

    public func getReceiveLimit(): Int64 {
    return receiveLimit
    }

    public func getSendLimit(): Int64 {
    // TODO[DTLS] Implement Path-MTU discovery?
    scovery?        return sendLimit
    }

    public func receive(buf: Array<Int8>, off: Int64, len: Int64, waitMillis: Int64): Int64 {
    socket.setSoTimeout(waitMillis)
    let packet: DatagramPacket = DatagramPacket(buf, off, len)
    socket.receive(packet)
    return packet.getLength()
    }

    public func send(buf: Array<Int8>, off: Int64, len: Int64) {
    if (len > getSendLimit())        {
            /*
             * RFC 4347 4.1.1. "If the application attempts to send a record larger than the MTU,
             * the DTLS implementation SHOULD generate an error, thus avoiding sending a packet
             * which will be fragmented."
             */
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let packet: DatagramPacket = DatagramPacket(buf, off, len)
    socket.send(packet)
    }

    public func close() {
    socket.close()
    }

}