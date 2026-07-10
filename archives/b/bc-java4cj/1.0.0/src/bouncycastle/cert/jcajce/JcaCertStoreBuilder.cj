// JcaCertStoreBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.JcaCertStoreBuilder
// 模块: bouncycastle::cert::jcajce

use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::jce::cert::CertStore
use bouncycastle::jce::cert::CollectionCertStoreParameters
use bouncycastle::util::Store
use std::collection
use std::security

class JcaCertStoreBuilder {

    public func addCertificates(certStore: Store): JcaCertStoreBuilder {
    certs.appendAll(certStore.getMatches(null))
    return this
    }

    public func addCertificate(cert: X509CertificateHolder): JcaCertStoreBuilder {
    certs.append(cert)
    return this
    }

    public func addCRLs(crlStore: Store): JcaCertStoreBuilder {
    crls.appendAll(crlStore.getMatches(null))
    return this
    }

    public func addCRL(crl: X509CRLHolder): JcaCertStoreBuilder {
    crls.append(crl)
    return this
    }

    public func setProvider(providerName: String): JcaCertStoreBuilder {
    certificateConverter.setProvider(providerName)
    crlConverter.setProvider(providerName)
    this.provider = providerName
    return this
    }

    public func setType(type: String): JcaCertStoreBuilder {
    this.type = type
    return this
    }

    public func build(): CertStore {
    let params: CollectionCertStoreParameters = convertHolders(certificateConverter, crlConverter)
    if (provider instanceof String)        {
            return CertStore.getInstance(type, params, (String)provider) {
    }
    if (provider instanceof Provider)        {
            return CertStore.getInstance(type, params, (Provider)provider) {
    }
    return CertStore.getInstance(type, params)
    }

    public func convertHolders(certificateConverter: JcaX509CertificateConverter, crlConverter: JcaX509CRLConverter): CollectionCertStoreParameters {
    let jcaObjs: Array = new ArrayList(certs.size + crls.size)
    var it = certs.iterator()
    while (it.hasNext()) {
        it.next()))
        )        {
            jcaObjs.add(certificateConverter.getCertificate((X509CertificateHolder
    }
    var it = crls.iterator()
    while (it.hasNext()) {
        it.next()))
        )        {
            jcaObjs.add(crlConverter.getCRL((X509CRLHolder
    }
    return CollectionCertStoreParameters(jcaObjs)
    }

}