// PrivateKeyFactory.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.util.PrivateKeyFactory
// 模块: bouncycastle::pqc::crypto::util

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::asn1::CMCEPrivateKey
use bouncycastle::pqc::asn1::FalconPrivateKey
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::asn1::SPHINCS256KeyParams
use bouncycastle::pqc::asn1::SPHINCSPLUSPrivateKey
use bouncycastle::pqc::asn1::SPHINCSPLUSPublicKey
use bouncycastle::pqc::crypto::cmce::CMCEParameters
use bouncycastle::pqc::crypto::cmce::CMCEPrivateKeyParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPrivateKeyParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPublicKeyParameters
use bouncycastle::pqc::crypto::falcon::FalconParameters
use bouncycastle::pqc::crypto::falcon::FalconPrivateKeyParameters
use bouncycastle::pqc::crypto::frodo::FrodoParameters
use bouncycastle::pqc::crypto::frodo::FrodoPrivateKeyParameters
use bouncycastle::pqc::crypto::hqc::HQCParameters
use bouncycastle::pqc::crypto::hqc::HQCPrivateKeyParameters
use bouncycastle::pqc::crypto::mldsa::MLDSAParameters
use bouncycastle::pqc::crypto::mldsa::MLDSAPrivateKeyParameters
use bouncycastle::pqc::crypto::mldsa::MLDSAPublicKeyParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMPrivateKeyParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMPublicKeyParameters
use bouncycastle::pqc::crypto::newhope::NHPrivateKeyParameters
use bouncycastle::pqc::crypto::ntru::NTRUParameters
use bouncycastle::pqc::crypto::ntru::NTRUPrivateKeyParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimeParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimePrivateKeyParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimePrivateKeyParameters
use bouncycastle::pqc::crypto::saber::SABERParameters
use bouncycastle::pqc::crypto::saber::SABERPrivateKeyParameters
use bouncycastle::pqc::crypto::slhdsa::SLHDSAParameters
use bouncycastle::pqc::crypto::slhdsa::SLHDSAPrivateKeyParameters
use bouncycastle::pqc::crypto::sphincs::SPHINCSPrivateKeyParameters
use bouncycastle::pqc::legacy::bike::BIKEParameters
use bouncycastle::pqc::legacy::bike::BIKEPrivateKeyParameters
use bouncycastle::pqc::legacy::picnic::PicnicParameters
use bouncycastle::pqc::legacy::picnic::PicnicPrivateKeyParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusPrivateKeyParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::io

class PrivateKeyFactory {

    static public func createKey(privateKeyInfoData: Array<Int8>): AsymmetricKeyParameter {
    if (privateKeyInfoData == null)        {
            throw new IllegalArgumentException("privateKeyInfoData array null") {
    }
    if (privateKeyInfoData.size == 0)        {
            throw new IllegalArgumentException("privateKeyInfoData array empty") {
    }
    return createKey(PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(privateKeyInfoData)))
    }

    static public func parseOctetString(octStr: ASN1OctetString, expectedLength: Int64): ASN1OctetString {
    let data: Array<Int8> = octStr.getOctets()
    //
    //
    // it's the right length for a RAW encoding, just return it.
    //
    turn it.      //        if (data.size == expectedLength)        {
            return octStr;
        }
    //
    //
    // possible internal OCTET STRING, possibly long form with or without the internal OCTET STRING
    T STRING        ASN1OctetString obj = Utils.parseOctetData(data)
    if (obj != null)        {
            return ASN1OctetString.getInstance(obj) {
    }
    return octStr
    }

    static public func parsePrimitiveString(octStr: ASN1OctetString, expectedLength: Int64): ASN1Primitive {
    let data: Array<Int8> = octStr.getOctets()
    //
    //
    // it's the right length for a RAW encoding, just return it.
    //
    turn it.      //        if (data.size == expectedLength)        {
            return octStr;
        }
    //
    //
    // possible internal OCTET STRING, possibly long form with or without the internal OCTET STRING
    // or possible SEQUENCE
    T STRINGSEQUENCE        ASN1Encodable obj = Utils.parseData(data)
    if (obj instanceof ASN1OctetString)        {
            return ASN1OctetString.getInstance(obj) {
    }
    if (obj instanceof ASN1Sequence)        {
            return ASN1Sequence.getInstance(obj) {
    }
    return octStr
    }

    static public func convert(octets: Array<Int8>): Array<Int16> {
    let rv: Array<Int16> = Array<Int16>(octets.size / 2)
    var i = 0
    while (i != rv.size) {
        rv[i] = Pack.littleEndianToShort(octets, i * 2)
        i++
    }
    return rv
    }

}