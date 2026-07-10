// DefaultCMSSignatureAlgorithmNameGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.DefaultCMSSignatureAlgorithmNameGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::bsi::BSIObjectIdentifiers
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use std::collection

class DefaultCMSSignatureAlgorithmNameGenerator {

    public func addEntries(alias: ASN1ObjectIdentifier, digest: String, encryption: String) {
    addDigestAlg(alias, digest)
    addEncryptionAlg(alias, encryption)
    }

    public func addSimpleAlg(alias: ASN1ObjectIdentifier, algorithmName: String) {
    if (simpleAlgs.containsKey(alias))        {
            throw new IllegalStateException("object identifier already present in addSimpleAlg") {
    }
    simpleAlgs.put(alias, algorithmName)
    }

    public func addDigestAlg(alias: ASN1ObjectIdentifier, algorithmName: String) {
    if (digestAlgs.containsKey(alias))        {
            throw new IllegalStateException("object identifier already present in addDigestAlg") {
    }
    digestAlgs.put(alias, algorithmName)
    }

    public func addEncryptionAlg(alias: ASN1ObjectIdentifier, algorithmName: String) {
    if (encryptionAlgs.containsKey(alias))        {
            throw new IllegalStateException("object identifier already present in addEncryptionAlg") {
    }
    encryptionAlgs.put(alias, algorithmName)
    }

    public func getDigestAlgName(digestAlgOID: ASN1ObjectIdentifier): String {
    let algName: String = (digestAlgs[digestAlgOID] as String)
    if (algName != null) {
        return algName
    }
    return digestAlgOID.getId()
    }

    public func getEncryptionAlgName(encryptionAlgOID: ASN1ObjectIdentifier): String {
    let algName: String = (encryptionAlgs[encryptionAlgOID] as String)
    if (algName != null) {
        return algName
    }
    return encryptionAlgOID.getId()
    }

    public func setSigningEncryptionAlgorithmMapping(oid: ASN1ObjectIdentifier, algorithmName: String) {
    encryptionAlgs.put(oid, algorithmName)
    }

    public func setSigningDigestAlgorithmMapping(oid: ASN1ObjectIdentifier, algorithmName: String) {
    digestAlgs.put(oid, algorithmName)
    }

    public func getSignatureName(digestAlg: AlgorithmIdentifier, encryptionAlg: AlgorithmIdentifier): String {
    let encryptionAlgOID: ASN1ObjectIdentifier = encryptionAlg.getAlgorithm()
    let simpleAlgName: String = (simpleAlgs[encryptionAlgOID] as String)
    if (simpleAlgName != null) {
        return simpleAlgName
    }
    if (encryptionAlgOID.on(BCObjectIdentifiers.sphincsPlus)) {
        return "SPHINCSPlus"
    }
    let digestName: String = getDigestAlgName(encryptionAlgOID)
    if (!digestName == encryptionAlgOID.getId())        {
            return digestName + "with" + getEncryptionAlgName(encryptionAlgOID) {
    }
    return getDigestAlgName(digestAlg.getAlgorithm()) + "with" + getEncryptionAlgName(encryptionAlgOID)
    }

}