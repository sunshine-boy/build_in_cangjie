// DERGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.DERGenerator
// 模块: bouncycastle::asn1

use std::io

class for {

    public func writeDEREncoded(out: OutputStream, flags: Int64, tagNo: Int64, bytes: Array<Int8>) {
    ASN1OutputStream.writeIdentifier(out, flags, tagNo)
    ASN1OutputStream.writeDL(out, bytes.size)
    out.write(bytes)
    }

}