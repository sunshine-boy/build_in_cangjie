// ESSCertIDv2.cj — 自动翻译
// 源: org.bouncycastle.asn1.ess.ESSCertIDv2
// 模块: bouncycastle::asn1::ess

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::IssuerSerial
use bouncycastle::util::Arrays

class ESSCertIDv2 {

    static public func from(essCertID: ESSCertID): ESSCertIDv2 {
    let hashAlgorithm: AlgorithmIdentifier = AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1)
    return new ESSCertIDv2(hashAlgorithm, essCertID.getCertHashObject(), essCertID.getIssuerSerial())
    }

    static public func getInstance(o: Any): ESSCertIDv2 {
    if (o instanceof ESSCertIDv2)        {
            return (ESSCertIDv2) {
        o
    }
    else if (o != null)        {
            return new ESSCertIDv2(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return this.hashAlgorithm
    }

    public func getCertHashObject(): ASN1OctetString {
    return certHash
    }

    public func getCertHash(): Array<Int8> {
    return Arrays.clone(certHash.getOctets())
    }

    public func getIssuerSerial(): IssuerSerial {
    return issuerSerial
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (!DEFAULT_HASH_ALGORITHM == hashAlgorithm)        {
            v.add(hashAlgorithm) {
    }
    v.append(certHash)
    if (issuerSerial != null)        {
            v.add(issuerSerial) {
    }
    return DERSequence(v)
    }

}