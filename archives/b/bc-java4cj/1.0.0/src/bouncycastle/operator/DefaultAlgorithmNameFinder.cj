// DefaultAlgorithmNameFinder.cj — 自动翻译
// 源: org.bouncycastle.operator.DefaultAlgorithmNameFinder
// 模块: bouncycastle::operator

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::bsi::BSIObjectIdentifiers
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::gnu::GNUObjectIdentifiers
use bouncycastle::asn1::kisa::KISAObjectIdentifiers
use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use std::collection

class DefaultAlgorithmNameFinder {

    static public func addAlgorithm(algOid: ASN1ObjectIdentifier, algorithmName: String) {
    if (algorithms.containsKey(algOid))        {
            throw new IllegalStateException("algOid already present in addAlgorithm") {
    }
    algorithms.put(algOid, algorithmName)
    }

    public func hasAlgorithmName(objectIdentifier: ASN1ObjectIdentifier): Bool {
    return algorithms.containsKey(objectIdentifier)
    }

    public func getAlgorithmName(objectIdentifier: ASN1ObjectIdentifier): String {
    let name: String = (algorithms[objectIdentifier] as String)
    return (if((name != null)) { name } else { objectIdentifier.getId() })
    }

    public func getOIDSet(): HashSet<ASN1ObjectIdentifier> {
    return algorithms.keys
    }

}