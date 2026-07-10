// NewSessionTicket.cj — 自动翻译
// 源: org.bouncycastle.tls.NewSessionTicket
// 模块: bouncycastle::tls

use std::io

class NewSessionTicket {

    public func getTicketLifetimeHint(): Int64 {
    return ticketLifetimeHint
    }

    public func getTicket(): Array<Int8> {
    return ticket
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint32(ticketLifetimeHint, output)
    TlsUtils.writeOpaque16(ticket, output)
    }

    static public func parse(input: InputStream): NewSessionTicket {
    let ticketLifetimeHint: Int64 = TlsUtils.readUint32(input)
    let ticket: Array<Int8> = TlsUtils.readOpaque16(input)
    return NewSessionTicket(ticketLifetimeHint, ticket)
    }

}