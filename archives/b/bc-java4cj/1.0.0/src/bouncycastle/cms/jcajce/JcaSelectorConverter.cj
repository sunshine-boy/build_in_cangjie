// JcaSelectorConverter.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcaSelectorConverter
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x500::X500Name
use bouncycastle::cms::KeyTransRecipientId
use bouncycastle::cms::SignerId
use std::security

class JcaSelectorConverter {

    public func getSignerId(certSelector: X509CertSelector): SignerId {
    try{
        if (certSelector.getSubjectKeyIdentifier() != null)
        {
            return new SignerId(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber(), ASN1OctetString.getInstance(certSelector.getSubjectKeyIdentifier()).getOctets());
        }
        else
        {
            return new SignerId(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber());
        }
}
    catch (Exception e){
    throw new IllegalArgumentException("conversion failed: " + e.toString());
}
    }

    public func getKeyTransRecipientId(certSelector: X509CertSelector): KeyTransRecipientId {
    try{
        if (certSelector.getSubjectKeyIdentifier() != null)
        {
            return new KeyTransRecipientId(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber(), ASN1OctetString.getInstance(certSelector.getSubjectKeyIdentifier()).getOctets());
        }
        else
        {
            return new KeyTransRecipientId(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber());
        }
}
    catch (Exception e){
    throw new IllegalArgumentException("conversion failed: " + e.toString());
}
    }

}