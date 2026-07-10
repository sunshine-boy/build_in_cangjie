// DigestUtils.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.DigestUtils
// 模块: bouncycastle::pqc::crypto

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use std::collection

class DigestUtils {

    static public func getDigestOid(digestName: String): ASN1ObjectIdentifier {
    if (digestOids.containsKey(digestName))        {
            return (ASN1ObjectIdentifier)digestOids.get(digestName) {
    }
    throw Error("unrecognised digest algorithm: " + digestName)
    }

}