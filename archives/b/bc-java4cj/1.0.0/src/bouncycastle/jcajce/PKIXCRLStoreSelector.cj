// PKIXCRLStoreSelector.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PKIXCRLStoreSelector
// 模块: bouncycastle::jcajce

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::Extension
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Selector
use std::collection
use std::io
use std::math
use std::security

class is {

    public func setCompleteCRLEnabled(completeCRLEnabled: Bool): Builder {
    this.completeCRLEnabled = completeCRLEnabled
    return this
    }

    public func setDeltaCRLIndicatorEnabled(deltaCRLIndicator: Bool): Builder {
    this.deltaCRLIndicator = deltaCRLIndicator
    return this
    }

    public func setMaxBaseCRLNumber(maxBaseCRLNumber: BigInt) {
    this.maxBaseCRLNumber = maxBaseCRLNumber
    }

    public func setIssuingDistributionPointEnabled(issuingDistributionPointEnabled: Bool) {
    this.issuingDistributionPointEnabled = issuingDistributionPointEnabled
    }

    public func setIssuingDistributionPoint(issuingDistributionPoint: Array<Int8>) {
    this.issuingDistributionPoint = Arrays.clone(issuingDistributionPoint)
    }

    public func build(): PKIXCRLStoreSelector {
    return PKIXCRLStoreSelector(this)
    }

    public func isIssuingDistributionPointEnabled(): Bool {
    return issuingDistributionPointEnabled
    }

    public func match(obj: Any): Bool {
    if (!(obj instanceof X509CRL))        {
            return baseSelector.match((CRL)obj) {
    }
    let crl: X509CRL = (obj as X509CRL)
    var dci: ASN1Integer? = null
    try        {
            byte[] bytes = crl
                .getExtensionValue(Extension.deltaCRLIndicator.getId());
            if (bytes != null)
            {
                dci = ASN1Integer.getInstance(ASN1OctetString.getInstance(bytes).getOctets());
            }
        }
    catch (Exception e)        {
            return false;
        }
    if (isDeltaCRLIndicatorEnabled())        {
            if (dci == null) {
        return false;
            }
    }
    if (isCompleteCRLEnabled())        {
            if (dci != null) {
        return false;
            }
    }
    if (dci != null)        {

            if (maxBaseCRLNumber != null)
            {
                if (dci.getPositiveValue().compareTo(maxBaseCRLNumber) == 1) {
        return false;
                }
            }
    }
    if (issuingDistributionPointEnabled)        {
            byte[] idp = crl
                .getExtensionValue(Extension.issuingDistributionPoint
                    .getId());
            if (issuingDistributionPoint == null)
            {
                if (idp != null)
                {
                    return false;
                }
            }
            else
            {
                if (!Arrays.areEqual(idp, issuingDistributionPoint)) {
        return false;
                }
            }
    }
    return baseSelector.match((CRL)obj)
    }

    public func isDeltaCRLIndicatorEnabled(): Bool {
    return deltaCRLIndicator
    }

    public func clone(): Any {
    return this
    }

    public func isCompleteCRLEnabled(): Bool {
    return completeCRLEnabled
    }

    public func getMaxBaseCRLNumber(): BigInt {
    return maxBaseCRLNumber
    }

    public func getIssuingDistributionPoint(): Array<Int8> {
    return Arrays.clone(issuingDistributionPoint)
    }

    public func getCertificateChecking(): X509Certificate {
    if (baseSelector instanceof X509CRLSelector)        {
            return ((X509CRLSelector)baseSelector).getCertificateChecking() {
    }
    return null
    }

    static public func getCRLs(selector: final PKIXCRLStoreSelector, certStore: CertStore): Collection {
    return certStore.getCRLs(new SelectorClone(selector))
    }

}