// JcaSelectorConverter.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcaSelectorConverter
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x500::X500Name
use bouncycastle::cms::KeyTransRecipientId
use bouncycastle::cms::SignerId
use bouncycastle::util::Exceptions
use std::io
use std::security

class JcaSelectorConverter {

    public func getSignerId(certSelector: X509CertSelector): SignerId {
    try        {
            if (certSelector.getSubjectKeyIdentifier() != null)
            {
                return new SignerId(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber(), ASN1OctetString.getInstance(certSelector.getSubjectKeyIdentifier()).getOctets());
            }
            else
            {
                return new SignerId(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber());
            }
        }
    catch (IOException e)        {
            throw Exceptions.illegalArgumentException("unable to convert issuer", e);
        }
    }

    public func getKeyTransRecipientId(certSelector: X509CertSelector): KeyTransRecipientId {
    try        {
            if (certSelector.getSubjectKeyIdentifier() != null)
            {
                return new KeyTransRecipientId(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber(), ASN1OctetString.getInstance(certSelector.getSubjectKeyIdentifier()).getOctets());
            }
            else
            {
                return new KeyTransRecipientId(X500Name.getInstance(certSelector.getIssuerAsBytes()), certSelector.getSerialNumber());
            }
        }
    catch (IOException e)        {
            throw Exceptions.illegalArgumentException("unable to convert issuer", e);
        }
    }

}