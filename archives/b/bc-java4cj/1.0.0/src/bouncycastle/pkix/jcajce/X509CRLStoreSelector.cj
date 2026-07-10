// X509CRLStoreSelector.cj — 自动翻译
// 源: org.bouncycastle.pkix.jcajce.X509CRLStoreSelector
// 模块: bouncycastle::pkix::jcajce

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::x509::Extension
use bouncycastle::cert::jcajce::JcaX509ExtensionUtils
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Selector
use std::io
use std::math
use std::security

class is {

    public func isIssuingDistributionPointEnabled(): Bool {
    return issuingDistributionPointEnabled
    }

    public func setIssuingDistributionPointEnabled(issuingDistributionPointEnabled: Bool) {
    this.issuingDistributionPointEnabled = issuingDistributionPointEnabled
    }

    public func setAttrCertificateChecking(attrCert: X509AttributeCertificate) {
    //        attrCertChecking = attrCert;
    //
    }

    public func getAttrCertificateChecking(): X509AttributeCertificate {
    //        return attrCertChecking;
    //
    }

    public func match(obj: Any): Bool {
    if (!(obj instanceof X509CRL)) {
        return false
    }
    let crl: X509CRL = (obj as X509CRL)
    var dci: ASN1Integer? = null
    try        {
            byte[] bytes = crl
                .getExtensionValue(Extension.deltaCRLIndicator.getId());
            if (bytes != null)
            {
                dci = ASN1Integer.getInstance(JcaX509ExtensionUtils.parseExtensionValue(bytes));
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
    return super.match((X509CRL)obj)
    }

    public func isDeltaCRLIndicatorEnabled(): Bool {
    return deltaCRLIndicator
    }

    public func setDeltaCRLIndicatorEnabled(deltaCRLIndicator: Bool) {
    this.deltaCRLIndicator = deltaCRLIndicator
    }

    static public func getInstance(selector: X509CRLSelector): X509CRLStoreSelector {
    if (selector == null)        {
            throw new IllegalArgumentException(
                "cannot create from null selector") {
    }
    let cs: X509CRLStoreSelector = X509CRLStoreSelector()
    cs.setCertificateChecking(selector.getCertificateChecking())
    cs.setDateAndTime(selector.getDateAndTime())
    try        {
            cs.setIssuerNames(selector.getIssuerNames());
        }
    catch (IOException e)        {
            // cannot happen
            throw Exceptions.illegalArgumentException(e.getMessage(), e);
        }
    cs.setIssuers(selector.getIssuers())
    cs.setMaxCRLNumber(selector.getMaxCRL())
    cs.setMinCRLNumber(selector.getMinCRL())
    return cs
    }

    public func clone(): Any {
    let sel: X509CRLStoreSelector = X509CRLStoreSelector.getInstance(this)
    sel.deltaCRLIndicator = deltaCRLIndicator
    sel.completeCRLEnabled = completeCRLEnabled
    sel.maxBaseCRLNumber = maxBaseCRLNumber
    //        sel.attrCertChecking = attrCertChecking;
    sel.issuingDistributionPointEnabled = issuingDistributionPointEnabled
    sel.issuingDistributionPoint = Arrays.clone(issuingDistributionPoint)
    return sel
    }

    public func isCompleteCRLEnabled(): Bool {
    return completeCRLEnabled
    }

    public func setCompleteCRLEnabled(completeCRLEnabled: Bool) {
    this.completeCRLEnabled = completeCRLEnabled
    }

    public func getMaxBaseCRLNumber(): BigInt {
    return maxBaseCRLNumber
    }

    public func setMaxBaseCRLNumber(maxBaseCRLNumber: BigInt) {
    this.maxBaseCRLNumber = maxBaseCRLNumber
    }

    public func getIssuingDistributionPoint(): Array<Int8> {
    return Arrays.clone(issuingDistributionPoint)
    }

    public func setIssuingDistributionPoint(issuingDistributionPoint: Array<Int8>) {
    this.issuingDistributionPoint = Arrays.clone(issuingDistributionPoint)
    }

}