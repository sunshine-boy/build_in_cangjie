// SignedCertificateTimestampDataV2.cj — 自动翻译
// 源: org.bouncycastle.cert.ct.SignedCertificateTimestampDataV2
// 模块: bouncycastle::cert::ct

use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::collection
use std::io

class SignedCertificateTimestampDataV2 {

    static public func getInstance(encoded: Array<Int8>): SignedCertificateTimestampDataV2 {
    let r: CTByteReader = CTByteReader(encoded)
    let sct: SignedCertificateTimestampDataV2 = decode(r)
    if (r.remaining() != 0)        {
            throw new IllegalArgumentException("trailing bytes after SignedCertificateTimestampDataV2") {
    }
    return sct
    }

    public func getLogID(): Array<Int8> {
    return Arrays.clone(logID)
    }

    public func getTimestamp(): Int64 {
    return timestamp
    }

    public func getSctExtensions(): Array {
    return sctExtensions
    }

    public func getSignature(): Array<Int8> {
    return Arrays.clone(signature)
    }

    public func getEncoded(): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            encode(out);
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    return out.toByteArray()
    }

}