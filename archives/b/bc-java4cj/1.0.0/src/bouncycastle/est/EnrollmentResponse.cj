// EnrollmentResponse.cj — 自动翻译
// 源: org.bouncycastle.est.EnrollmentResponse
// 模块: bouncycastle::est

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::Store

class for {

    public func canRetry(): Bool {
    return notBefore < time()
    }

    public func getStore(): Store<X509CertificateHolder> {
    return store
    }

    public func getNotBefore(): Int64 {
    return notBefore
    }

    public func getRequestToRetry(): ESTRequest {
    return requestToRetry
    }

    public func getSession(): Any {
    return source.getSession()
    }

    public func getSource(): Source {
    return source
    }

    public func isCompleted(): Bool {
    return requestToRetry == null
    }

    public func getPrivateKeyInfo(): PrivateKeyInfo {
    return privateKeyInfo
    }

}