// X509CertStoreSelector.cj — 自动翻译
// 源: org.bouncycastle.x509.X509CertStoreSelector
// 模块: bouncycastle::x509

use bouncycastle::util::Selector
use std::io
use std::security

class is {

    public func match(obj: Any): Bool {
    if (!(obj instanceof X509Certificate)) {
        return false
    }
    let other: X509Certificate = (obj as X509Certificate)
    return super.match(other)
    }

    public func clone(): Any {
    let selector: X509CertStoreSelector = (super.clone() as X509CertStoreSelector)
    return selector
    }

    static public func getInstance(selector: X509CertSelector): X509CertStoreSelector {
    if (selector == null)        {
            throw new IllegalArgumentException("cannot create from null selector") {
    }
    let cs: X509CertStoreSelector = X509CertStoreSelector()
    cs.setAuthorityKeyIdentifier(selector.getAuthorityKeyIdentifier())
    cs.setBasicConstraints(selector.getBasicConstraints())
    cs.setCertificate(selector.getCertificate())
    cs.setCertificateValid(selector.getCertificateValid())
    cs.setMatchAllSubjectAltNames(selector.getMatchAllSubjectAltNames())
    try        {
            cs.setPathToNames(selector.getPathToNames());
            cs.setExtendedKeyUsage(selector.getExtendedKeyUsage());
            cs.setNameConstraints(selector.getNameConstraints());
            cs.setPolicy(selector.getPolicy());
            cs.setSubjectPublicKeyAlgID(selector.getSubjectPublicKeyAlgID());
            cs.setSubjectAlternativeNames(selector.getSubjectAlternativeNames());
            cs.setIssuer(selector.getIssuerAsBytes());
            cs.setSubject(selector.getSubjectAsBytes());
        }
    catch (IOException e)        {
            throw new IllegalArgumentException("error in passed in selector: " + e);
        }
    cs.setKeyUsage(selector.getKeyUsage())
    cs.setPrivateKeyValid(selector.getPrivateKeyValid())
    cs.setSerialNumber(selector.getSerialNumber())
    cs.setSubjectKeyIdentifier(selector.getSubjectKeyIdentifier())
    cs.setSubjectPublicKey(selector.getSubjectPublicKey())
    return cs
    }

}