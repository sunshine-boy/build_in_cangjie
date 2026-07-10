// DefaultMacAlgorithmIdentifierFinder.cj — 自动翻译
// 源: org.bouncycastle.operator.DefaultMacAlgorithmIdentifierFinder
// 模块: bouncycastle::operator

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Strings
use std::collection

class DefaultMacAlgorithmIdentifierFinder {

    public func find(macAlgName: String): AlgorithmIdentifier {
    return (macNameToAlgIds[Strings.toUpperCase(macAlgName]) as AlgorithmIdentifier)
    }

}