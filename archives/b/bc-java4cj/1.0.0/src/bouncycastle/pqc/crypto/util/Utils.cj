// Utils.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.util.Utils
// 模块: bouncycastle::pqc::crypto::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::asn1::SPHINCS256KeyParams
use bouncycastle::pqc::crypto::cmce::CMCEParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumParameters
use bouncycastle::pqc::crypto::falcon::FalconParameters
use bouncycastle::pqc::crypto::frodo::FrodoParameters
use bouncycastle::pqc::crypto::hqc::HQCParameters
use bouncycastle::pqc::crypto::mldsa::MLDSAParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMParameters
use bouncycastle::pqc::crypto::ntru::NTRUParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimeParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeParameters
use bouncycastle::pqc::crypto::saber::SABERParameters
use bouncycastle::pqc::crypto::slhdsa::SLHDSAParameters
use bouncycastle::pqc::crypto::sphincs::SPHINCSKeyParameters
use bouncycastle::pqc::legacy::bike::BIKEParameters
use bouncycastle::pqc::legacy::picnic::PicnicParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusParameters
use bouncycastle::util::Integers
use std::collection
use std::io

class Utils {

    static public func getAlgorithmIdentifier(digestName: String): AlgorithmIdentifier {
    if (digestName == "SHA-1")        {
            return new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1, DERNull.INSTANCE) {
    }
    if (digestName == "SHA-224")        {
            return new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha224) {
    }
    if (digestName == "SHA-256")        {
            return new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256) {
    }
    if (digestName == "SHA-384")        {
            return new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384) {
    }
    if (digestName == "SHA-512")        {
            return new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512) {
    }
    throw Error("unrecognised digest algorithm: " + digestName)
    }

    static public func getDigestName(digestOid: ASN1ObjectIdentifier): String {
    if (digestOid == OIWObjectIdentifiers.idSHA1) {
        return "SHA-1"
    }
    if (digestOid == NISTObjectIdentifiers.id_sha224) {
        return "SHA-224"
    }
    if (digestOid == NISTObjectIdentifiers.id_sha256) {
        return "SHA-256"
    }
    if (digestOid == NISTObjectIdentifiers.id_sha384) {
        return "SHA-384"
    }
    if (digestOid == NISTObjectIdentifiers.id_sha512) {
        return "SHA-512"
    }
    throw Error("unrecognised digest algorithm: " + digestOid)
    }

    static public func isRaw(data: Array<Int8>): Bool {
    // check well-formed first
    ed first        ByteArrayInputStream bIn = new ByteArrayInputStream(data)
    let tag: Int64 = bIn.read()
    let len: Int64 = readLen(bIn)
    if (len != bIn.available()) {
        return true
    }
    return false
    }

}