// X509CertPairStoreSelector.cj — 自动翻译
// 源: org.bouncycastle.x509.X509CertPairStoreSelector
// 模块: bouncycastle::x509

use bouncycastle::util::Selector

class is {

    public func getCertPair(): X509CertificatePair {
    return certPair
    }

    public func setCertPair(certPair: X509CertificatePair) {
    this.certPair = certPair
    }

    public func setForwardSelector(forwardSelector: X509CertStoreSelector) {
    this.forwardSelector = forwardSelector
    }

    public func setReverseSelector(reverseSelector: X509CertStoreSelector) {
    this.reverseSelector = reverseSelector
    }

    public func clone(): Any {
    let cln: X509CertPairStoreSelector = X509CertPairStoreSelector()
    cln.certPair = certPair
    if (forwardSelector != null)        {
            cln.setForwardSelector((X509CertStoreSelector) forwardSelector
                    .clone()) {
    }
    if (reverseSelector != null)        {
            cln.setReverseSelector((X509CertStoreSelector) reverseSelector
                    .clone()) {
    }
    return cln
    }

    public func match(obj: Any): Bool {
    try        {
            if (!(obj instanceof X509CertificatePair))
            {
                return false;
            }
            X509CertificatePair pair = (X509CertificatePair)obj;

            if (forwardSelector != null
                    && !forwardSelector.match((Object)pair.getForward()))
            {
                return false;
            }

            if (reverseSelector != null
                    && !reverseSelector.match((Object)pair.getReverse()))
            {
                return false;
            }

            if (certPair != null)
            {
                return certPair == obj;
            }

            return true;
        }
    catch (Exception e)        {
            return false;
        }
    }

    public func getForwardSelector(): X509CertStoreSelector {
    return forwardSelector
    }

    public func getReverseSelector(): X509CertStoreSelector {
    return reverseSelector
    }

}