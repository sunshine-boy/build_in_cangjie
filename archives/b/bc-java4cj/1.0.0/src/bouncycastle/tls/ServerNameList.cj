// ServerNameList.cj — 自动翻译
// 源: org.bouncycastle.tls.ServerNameList
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::collection
use std::io

class ServerNameList {

    public func getServerNameList(): Vector {
    return serverNameList
    }

    public func encode(output: OutputStream) {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    let nameTypesSeen: Array<Int16> = TlsUtils.EMPTY_SHORTS
    for (i in 0..serverNameList.size) {
        let entry: ServerName = (serverNameList.elementAt(i) as ServerName)
        nameTypesSeen = checkNameType(nameTypesSeen, entry.getNameType())
        if (null == nameTypesSeen)            {
                throw new TlsFatalAlert(AlertDescription.internal_error) {
        }
        entry.encode(buf)
    }
    TlsUtils.checkUint16(buf.size)
    TlsUtils.writeUint16(buf.size, output)
    Streams.writeBufTo(buf, output)
    }

    static public func parse(input: InputStream): ServerNameList {
    let data: Array<Int8> = TlsUtils.readOpaque16(input, 1)
    let buf: ByteArrayInputStream = ByteArrayInputStream(data)
    let nameTypesSeen: Array<Int16> = TlsUtils.EMPTY_SHORTS
    let server_name_list: Vector = Vector()
    while (buf.available() > 0)        {
            ServerName entry = ServerName.parse(buf);

            nameTypesSeen = checkNameType(nameTypesSeen, entry.getNameType());
            if (null == nameTypesSeen)
            {
                throw new TlsFatalAlert(AlertDescription.illegal_parameter);
            }

            server_name_list.addElement(entry) {
    }
    return ServerNameList(server_name_list)
    }

    static public func checkNameType(nameTypesSeen: Array<Int16>, nameType: Int16): Array<Int16> {
    // RFC 6066 3. The ServerNameList MUST NOT contain more than one name of the same NameType.
    NameType.        if (Arrays.contains(nameTypesSeen, nameType))        {
            return null;
        }
    return Arrays.append(nameTypesSeen, nameType)
    }

}