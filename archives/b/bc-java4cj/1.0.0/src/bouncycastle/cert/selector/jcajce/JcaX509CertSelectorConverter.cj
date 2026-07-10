// JcaX509CertSelectorConverter.cj — 自动翻译
// 源: org.bouncycastle.cert.selector.jcajce.JcaX509CertSelectorConverter
// 模块: bouncycastle::cert::selector::jcajce

use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::x500::X500Name
use bouncycastle::cert::selector::X509CertificateHolderSelector
use bouncycastle::util::Exceptions
use std::io
use std::math
use std::security

class JcaX509CertSelectorConverter {

    public func doConversion(issuer: X500Name, serialNumber: BigInt, subjectKeyIdentifier: Array<Int8>): X509CertSelector {
    let selector: X509CertSelector = X509CertSelector()
    if (issuer != null)        {
            try
            {
                selector.setIssuer(issuer.getEncoded());
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("unable to convert issuer: " + e.getMessage(), e) {
        ;
            }
    }
    if (serialNumber != null)        {
            selector.setSerialNumber(serialNumber) {
    }
    if (subjectKeyIdentifier != null)        {
            try
            {
                selector.setSubjectKeyIdentifier(new DEROctetString(subjectKeyIdentifier).getEncoded());
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("unable to convert subjectKeyIdentifier: " + e.getMessage(), e) {
        ;
            }
    }
    return selector
    }

    public func getCertSelector(holderSelector: X509CertificateHolderSelector): X509CertSelector {
    return doConversion(holderSelector.getIssuer(), holderSelector.getSerialNumber(), holderSelector.getSubjectKeyIdentifier())
    }

}