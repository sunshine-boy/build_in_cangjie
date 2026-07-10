// PKCS12SafeBag.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS12SafeBag
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::pkcs::Attribute
use bouncycastle::asn1::pkcs::CRLBag
use bouncycastle::asn1::pkcs::CertBag
use bouncycastle::asn1::pkcs::EncryptedPrivateKeyInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::SafeBag
use bouncycastle::asn1::pkcs::SecretBag
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder

class for {

    public func toASN1Structure(): SafeBag {
    return safeBag
    }

    public func getType(): ASN1ObjectIdentifier {
    return safeBag.getBagId()
    }

    public func getAttributes(): Array<Attribute> {
    let attrs: ASN1Set = safeBag.getBagAttributes()
    if (attrs == null) {
        return null
    }
    let attributes: Array<Attribute> = Array<Attribute>(attrs.size)
    var i = 0
    while (i != attrs.size) {
        attributes[i] = Attribute.getInstance(attrs.getObjectAt(i))
        i++
    }
    return attributes
    }

    public func getBagValue(): Any {
    if (getType().equals(PKCSObjectIdentifiers.pkcs8ShroudedKeyBag))        {
            return new PKCS8EncryptedPrivateKeyInfo(EncryptedPrivateKeyInfo.getInstance(safeBag.getBagValue())) {
    }
    if (getType().equals(PKCSObjectIdentifiers.certBag))        {
            CertBag certBag = CertBag.getInstance(safeBag.getBagValue());

            return new X509CertificateHolder(Certificate.getInstance(ASN1OctetString.getInstance(certBag.getCertValue()).getOctets())) {
    }
    if (getType().equals(PKCSObjectIdentifiers.keyBag))        {
            return PrivateKeyInfo.getInstance(safeBag.getBagValue()) {
    }
    if (getType().equals(PKCSObjectIdentifiers.crlBag))        {
            CRLBag crlBag = CRLBag.getInstance(safeBag.getBagValue());

            return new X509CRLHolder(CertificateList.getInstance(ASN1OctetString.getInstance(crlBag.getCrlValue()).getOctets())) {
    }
    if (getType().equals(PKCSObjectIdentifiers.secretBag))        {
            return new PKCS12SecretBag(SecretBag.getInstance(safeBag.getBagValue())) {
    }
    return safeBag.getBagValue()
    }

}