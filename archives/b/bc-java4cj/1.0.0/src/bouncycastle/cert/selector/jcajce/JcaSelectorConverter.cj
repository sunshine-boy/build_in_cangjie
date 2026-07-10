// JcaSelectorConverter.cj — 自动翻译
// 源: org.bouncycastle.cert.selector.jcajce.JcaSelectorConverter
// 模块: bouncycastle::cert::selector::jcajce

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x500::X500Name
use bouncycastle::cert::selector::X509CertificateHolderSelector
use bouncycastle::jce::cert::X509CertSelector

class JcaSelectorConverter {

    public func getCertificateHolderSelector(certSelector: X509CertSelector): X509CertificateHolderSelector {
    try{
        if (certSelector.getSubjectKeyIdentifier() != null)
        {
            return new X509CertificateHolderSelector(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber(), ASN1OctetString.getInstance(certSelector.getSubjectKeyIdentifier()).getOctets());
        }
        else
        {
            return new X509CertificateHolderSelector(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber());
        }
}
    catch (Exception e){
throw new IllegalArgumentException("conversion failed: " + e.toString());
}
    }

}