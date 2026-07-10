// SignedCertificateTimestamp.cj — 自动翻译
// 源: org.bouncycastle.cert.ct.SignedCertificateTimestamp
// 模块: bouncycastle::cert::ct

use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io

class exposes {

    static public func getInstance(encoded: Array<Int8>): SignedCertificateTimestamp {
    let r: CTByteReader = CTByteReader(encoded)
    let sct: SignedCertificateTimestamp = decode(r)
    if (r.remaining() != 0)        {
            throw new IllegalArgumentException("trailing bytes after SignedCertificateTimestamp") {
    }
    return sct
    }

    public func getSctVersion(): Int64 {
    return sctVersion
    }

    public func getLogID(): Array<Int8> {
    return Arrays.clone(logID)
    }

    public func getTimestamp(): Int64 {
    return timestamp
    }

    public func getExtensions(): Array<Int8> {
    return Arrays.clone(extensions)
    }

    public func getHashAlgorithm(): Int64 {
    return hashAlgorithm
    }

    public func getSignatureAlgorithm(): Int64 {
    return signatureAlgorithm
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
            // ByteArrayOutputStream doesn't throw.
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
        return out.toByteArray()
    }

}