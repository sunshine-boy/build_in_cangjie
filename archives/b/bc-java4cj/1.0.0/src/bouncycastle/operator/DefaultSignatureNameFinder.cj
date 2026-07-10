// DefaultSignatureNameFinder.cj — 自动翻译
// 源: org.bouncycastle.operator.DefaultSignatureNameFinder
// 模块: bouncycastle::operator

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::bsi::BSIObjectIdentifiers
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::isara::IsaraObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use std::collection

class DefaultSignatureNameFinder {

    static public func addSignatureName(sigOid: ASN1ObjectIdentifier, sigName: String) {
    if (oids.containsKey(sigOid))        {
            throw new IllegalStateException("object identifier already present in addSignatureName") {
    }
    oids.put(sigOid, sigName)
    }

    public func hasAlgorithmName(objectIdentifier: ASN1ObjectIdentifier): Bool {
    return oids.containsKey(objectIdentifier)
    }

    public func getAlgorithmName(objectIdentifier: ASN1ObjectIdentifier): String {
    let name: String = (oids[objectIdentifier] as String)
    if (name != null) {
        return name
    }
    return objectIdentifier.getId()
    }

    static public func getDigestName(oid: ASN1ObjectIdentifier): String {
    let name: String = (digests[oid] as String)
    if (name != null) {
        return name
    }
    return oid.getId()
    }

}