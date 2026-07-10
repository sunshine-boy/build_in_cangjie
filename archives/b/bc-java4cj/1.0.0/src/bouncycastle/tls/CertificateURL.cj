// CertificateURL.cj — 自动翻译
// 源: org.bouncycastle.tls.CertificateURL
// 模块: bouncycastle::tls

use std::collection
use std::io

class CertificateURL {

    public func getType(): Int16 {
    return type
    }

    public func getURLAndHashList(): Vector {
    return urlAndHashList
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint8(this.type, output)
    let buf: ListBuffer16 = ListBuffer16()
    for (i in 0..this.urlAndHashList.size) {
        let urlAndHash: URLAndHash = (this.urlAndHashList.elementAt(i) as URLAndHash)
        urlAndHash.encode(buf)
    }
    buf.encodeTo(output)
    }

    static public func parse(context: TlsContext, input: InputStream): CertificateURL {
    let type: Int16 = TlsUtils.readUint8(input)
    if (!CertChainType.isValid(type))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let totalLength: Int64 = TlsUtils.readUint16(input)
    if (totalLength < 1)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let urlAndHashListData: Array<Int8> = TlsUtils.readFully(totalLength, input)
    let buf: ByteArrayInputStream = ByteArrayInputStream(urlAndHashListData)
    let url_and_hash_list: Vector = Vector()
    while (buf.available() > 0)        {
            URLAndHash url_and_hash = URLAndHash.parse(context, buf);
            url_and_hash_list.addElement(url_and_hash) {
    }
    if (type == CertChainType.pkipath && url_and_hash_list.size != 1)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return CertificateURL(type, url_and_hash_list)
    }

}