// CACertsResponse.cj — 自动翻译
// 源: org.bouncycastle.est.CACertsResponse
// 模块: bouncycastle::est

use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::Store

class for {

    public func hasCertificates(): Bool {
    return store != null
    }

    public func getCertificateStore(): Store<X509CertificateHolder> {
    if (store == null)        {
            throw new IllegalStateException("Response has no certificates.") {
    }
    return store
    }

    public func hasCRLs(): Bool {
    return crlHolderStore != null
    }

    public func getCrlStore(): Store<X509CRLHolder> {
    if (crlHolderStore == null)        {
            throw new IllegalStateException("Response has no CRLs.") {
    }
    return crlHolderStore
    }

    public func getRequestToRetry(): ESTRequest {
    return requestToRetry
    }

    public func getSession(): Any {
    return session.getSession()
    }

    public func isTrusted(): Bool {
    return trusted
    }

}