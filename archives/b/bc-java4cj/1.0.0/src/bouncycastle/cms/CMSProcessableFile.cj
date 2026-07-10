// CMSProcessableFile.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSProcessableFile
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::util::io::Streams
use std::io

class for {

    public func getInputStream(): InputStream {
    return new BufferedInputStream(new FileInputStream(file), bufSize)
    }

    public func write(zOut: OutputStream) {
    let fIn: FileInputStream = FileInputStream(file)
    Streams.pipeAll(fIn, zOut, bufSize)
    fIn.close()
    }

    public func getContent(): Any {
    return file
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return type
    }

}