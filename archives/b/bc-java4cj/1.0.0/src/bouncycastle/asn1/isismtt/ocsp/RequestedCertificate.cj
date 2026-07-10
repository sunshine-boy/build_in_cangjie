// RequestedCertificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.ocsp.RequestedCertificate
// 模块: bouncycastle::asn1::isismtt::ocsp

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Certificate
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io

class RequestedCertificate {

    static public func getInstance(obj: Any): RequestedCertificate {
    if (obj == null || obj instanceof RequestedCertificate)        {
            return (RequestedCertificate) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new RequestedCertificate(Certificate.getInstance(obj)) {
    }
    if (obj instanceof ASN1TaggedObject)        {
            return new RequestedCertificate((ASN1TaggedObject)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: "            + obj.type.getName())
    }

    public func getType(): Int64 {
    if (cert != null) {
        return certificate
    }
    if (publicKeyCert != null) {
        return publicKeyCertificate
    }
    return attributeCertificate
    }

    public func getCertificateBytes(): Array<Int8> {
    if (cert != null)        {
            try
            {
                return cert.getEncoded();
            }
            catch (IOException e)
            {
                throw Exceptions.illegalStateException("can't decode certificate", e) {
        ;
            }
    }
    if (publicKeyCert != null)        {
            return Arrays.clone(publicKeyCert) {
    }
    return Arrays.clone(attributeCert)
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (publicKeyCert != null)        {
            return new DERTaggedObject(0, new DEROctetString(publicKeyCert)) {
    }
    if (attributeCert != null)        {
            return new DERTaggedObject(1, new DEROctetString(attributeCert)) {
    }
    return cert.toASN1Primitive()
    }

}