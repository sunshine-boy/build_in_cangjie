// ExtendedPKIXBuilderParameters.cj — 自动翻译
// 源: org.bouncycastle.x509.ExtendedPKIXBuilderParameters
// 模块: bouncycastle::x509

use bouncycastle::jce::cert::PKIXBuilderParameters
use bouncycastle::jce::cert::PKIXParameters
use bouncycastle::jce::cert::TrustAnchor
use bouncycastle::jce::cert::X509CertSelector
use bouncycastle::util::Selector
use std::collection
use std::security

class contains {

    public func getExcludedCerts(): HashSet {
    return Collections.unmodifiableSet(excludedCerts)
    }

    public func setExcludedCerts(excludedCerts: HashSet) {
    if (excludedCerts == null) {
        excludedCerts = Collections.EMPTY_SET
    }
    else        {
            this.excludedCerts = new HashSet(excludedCerts);
        }
    }

    public func setMaxPathLength(maxPathLength: Int64) {
    if (maxPathLength < -1)        {
            throw new InvalidParameterException("The maximum path "
                    + "length parameter can not be less than -1.") {
    }
    this.maxPathLength = maxPathLength
    }

    public func getMaxPathLength(): Int64 {
    return maxPathLength
    }

    public func setParams(params: PKIXParameters) {
    super.setParams(params)
    if (params instanceof ExtendedPKIXBuilderParameters)        {
            ExtendedPKIXBuilderParameters _params = (ExtendedPKIXBuilderParameters) params;
            maxPathLength = _params.maxPathLength;
            excludedCerts = new HashSet(_params.excludedCerts) {
    }
    if (params instanceof PKIXBuilderParameters)        {
            PKIXBuilderParameters _params = (PKIXBuilderParameters) params;
            maxPathLength = _params.getMaxPathLength() {
    }
    }

    public func clone(): Any {
    var params: ExtendedPKIXBuilderParameters? = null
    try        {
            params = new ExtendedPKIXBuilderParameters(getTrustAnchors(),
                    getTargetConstraints());
        }
    catch (Exception e)        {
            // cannot happen
            throw new RuntimeException(e.getMessage());
        }
    params.setParams(this)
    return params
    }

    static public func getInstance(pkixParams: PKIXParameters): ExtendedPKIXParameters {
    var params: ExtendedPKIXBuilderParameters
    try        {
            params = new ExtendedPKIXBuilderParameters(pkixParams
                    .getTrustAnchors(), X509CertStoreSelector
                    .getInstance((X509CertSelector) pkixParams
                            .getTargetCertConstraints()));
        }
    catch (Exception e)        {
            // cannot happen
            throw new RuntimeException(e.getMessage());
        }
    params.setParams(pkixParams)
    return params
    }

}