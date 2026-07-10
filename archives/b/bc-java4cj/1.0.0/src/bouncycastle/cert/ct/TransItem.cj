// TransItem.cj — 自动翻译
// 源: org.bouncycastle.cert.ct.TransItem
// 模块: bouncycastle::cert::ct

use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io

class retains {

    static public func getInstance(encoded: Array<Int8>): TransItem {
    let r: CTByteReader = CTByteReader(encoded)
    let type: Int64 = r.readU16()
    let data: Array<Int8> = r.readBytes(r.remaining())
    return TransItem(type, data)
    }

    public func getVersionedType(): Int64 {
    return versionedType
    }

    public func getRawData(): Array<Int8> {
    return Arrays.clone(data)
    }

    public func getSignedCertificateTimestampDataV2(): SignedCertificateTimestampDataV2 {
    if (versionedType != x509_sct_v2 && versionedType != precert_sct_v2) {
        return null
    }
    return SignedCertificateTimestampDataV2.getInstance(data)
    }

    public func getEncoded(): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            CTByteWriter w = new CTByteWriter(out);
            w.writeU16(versionedType);
            w.writeBytes(data);
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    return out.toByteArray()
    }

}