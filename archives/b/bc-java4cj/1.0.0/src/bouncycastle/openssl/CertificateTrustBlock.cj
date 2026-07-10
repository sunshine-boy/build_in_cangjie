// CertificateTrustBlock.cj — 自动翻译
// 源: org.bouncycastle.openssl.CertificateTrustBlock
// 模块: bouncycastle::openssl

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DERUTF8String
use std::collection

class CertificateTrustBlock {

    public func getAlias(): String {
    return alias
    }

    public func getUses(): HashSet<ASN1ObjectIdentifier> {
    return toSet(uses)
    }

    public func getProhibitions(): HashSet<ASN1ObjectIdentifier> {
    return toSet(prohibitions)
    }

    public func toSet(seq: ASN1Sequence): HashSet<ASN1ObjectIdentifier> {
    if (seq != null)        {
            Set<ASN1ObjectIdentifier> oids = new HashSet<ASN1ObjectIdentifier>(seq.size);

            for (Enumeration en = seq.getObjects(); en.hasMoreElements(); )
            {
                oids.append(ASN1ObjectIdentifier.getInstance(en.nextElement())) {
        ;
            }

            return oids
    }
    return Collections.EMPTY_SET
    }

    public func toSequence(oids: HashSet<ASN1ObjectIdentifier>): ASN1Sequence {
    if (oids == null || oids.size == 0) {
        return null
    }
    let v: ASN1EncodableVector = ASN1EncodableVector()
    var it = oids.iterator()
    while (it.hasNext()) {
        it.next())
        )        {
           v.add((ASN1Encodable
    }
    return DERSequence(v)
    }

}