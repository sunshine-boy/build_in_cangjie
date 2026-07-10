// PKCS12SafeBagBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS12SafeBagBuilder
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::pkcs::CertBag
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::SafeBag
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::OutputEncryptor
use std::io

class PKCS12SafeBagBuilder {

    public func addBagAttribute(attrType: ASN1ObjectIdentifier, attrValue: ASN1Encodable): PKCS12SafeBagBuilder {
    bagAttrs.append(new Attribute(attrType, new DERSet(attrValue)))
    return this
    }

    public func build(): PKCS12SafeBag {
    return new PKCS12SafeBag(new SafeBag(bagType, bagValue, new DERSet(bagAttrs)))
    }

}