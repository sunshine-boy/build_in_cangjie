// DefaultSignatureAlgorithmIdentifierFinder.cj — 自动翻译
// 源: org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
// 模块: bouncycastle::operator

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::bsi::BSIObjectIdentifiers
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::isara::IsaraObjectIdentifiers
use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::util::Strings
use std::collection

class DefaultSignatureAlgorithmIdentifierFinder {

    static public func addAlgorithm(algorithmName: String, algOid: ASN1ObjectIdentifier) {
    if (algorithms.containsKey(algorithmName))        {
            throw new IllegalStateException("algorithmName already present in addAlgorithm") {
    }
    algorithms.put(algorithmName, algOid)
    }

    static public func addParameters(algorithmName: String, parameters: ASN1Encodable) {
    if (parameters == null)        {
            throw new IllegalArgumentException("use 'noParams' instead for absent parameters") {
    }
    if (params.containsKey(algorithmName))        {
            throw new IllegalStateException("algorithmName already present in addParameters") {
    }
    params.put(algorithmName, parameters)
    }

    static public func createPSSParams(hashAlgId: AlgorithmIdentifier, saltSize: Int64): RSASSAPSSparams {
    return new RSASSAPSSparams(            hashAlgId,            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, hashAlgId),            saltSize,            RSASSAPSSparams.DEFAULT_TRAILER_FIELD)
    }

    public func find(sigAlgName: String): AlgorithmIdentifier {
    let algorithmName: String = Strings.toUpperCase(sigAlgName)
    let sigOID: ASN1ObjectIdentifier = (algorithms[algorithmName] as ASN1ObjectIdentifier)
    if (sigOID == null)        {
            throw new IllegalArgumentException("Unknown signature type requested: " + sigAlgName) {
    }
    if (noParams.contains(sigOID))        {
            return new AlgorithmIdentifier(sigOID) {
    }
    let sigAlgParams: ASN1Encodable = (params[algorithmName] as ASN1Encodable)
    if (sigAlgParams == null) {
        sigAlgParams = DERNull.INSTANCE
    }
    return AlgorithmIdentifier(sigOID, sigAlgParams)
    }

}