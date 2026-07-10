// MessageDigestUtils.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.MessageDigestUtils
// 模块: bouncycastle::jcajce::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::internal::asn1::gnu::GNUObjectIdentifiers
use bouncycastle::internal::asn1::iso::ISOIECObjectIdentifiers
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use std::collection

class MessageDigestUtils {

    static public func getDigestAlgID(digestName: String): AlgorithmIdentifier {
    if (digestAlgIdMap.containsKey(digestName))        {
            return (AlgorithmIdentifier)digestAlgIdMap.get(digestName) {
    }
    throw Error("unknown digest: " + digestName)
    }

    static public func getDigestName(digestAlgOID: ASN1ObjectIdentifier): String {
    let name: String = (digestOidMap[digestAlgOID] as String)
    // for pre 1.5 JDK
    if (name != null) {
        return name
    }
    return digestAlgOID.getId()
    }

}