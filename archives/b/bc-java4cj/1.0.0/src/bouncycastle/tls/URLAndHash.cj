// URLAndHash.cj — 自动翻译
// 源: org.bouncycastle.tls.URLAndHash
// 模块: bouncycastle::tls

use bouncycastle::util::Strings
use std::io

class URLAndHash {

    public func getURL(): String {
    return url
    }

    public func getSHA1Hash(): Array<Int8> {
    return sha1Hash
    }

    public func encode(output: OutputStream) {
    let urlEncoding: Array<Int8> = Strings.toByteArray(this.url)
    TlsUtils.writeOpaque16(urlEncoding, output)
    if (this.sha1Hash == null)        {
            TlsUtils.writeUint8(0, output) {
    }
    else        {
            TlsUtils.writeUint8(1, output);
            output.write(this.sha1Hash);
        }
    }

    static public func parse(context: TlsContext, input: InputStream): URLAndHash {
    let urlEncoding: Array<Int8> = TlsUtils.readOpaque16(input, 1)
    let url: String = Strings.fromByteArray(urlEncoding)
    var sha1Hash: Array<Int8>? = null
    let padding: Int16 = TlsUtils.readUint8(input)
    match (padding)        {
        case 0:
            if (TlsUtils.isTLSv12(context))
            {
                throw new TlsFatalAlert(AlertDescription.illegal_parameter);
            }
            break;
        case 1:
            sha1Hash = TlsUtils.readFully(20, input);
            break;
        default:
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    return URLAndHash(url, sha1Hash)
    }

}