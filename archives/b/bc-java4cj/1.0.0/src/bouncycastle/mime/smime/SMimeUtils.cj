// SMimeUtils.cj — 自动翻译
// 源: org.bouncycastle.mime.smime.SMimeUtils
// 模块: bouncycastle::mime::smime

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::cms::CMSAlgorithm
use bouncycastle::util::Strings
use std::collection
use std::io

class SMimeUtils {

    public func write(buf[]: Int8, off: Int64, len: Int64) {
    if (buf == null)                {
                    throw new NullPointerException() {
    }
    if ((off | len | (buf.size - (len + off)) | (off + len)) < 0)                {
                    throw new IndexOutOfBoundsException() {
    }
    out.write(buf, off, len)
    }

    public func close() {
    }

}