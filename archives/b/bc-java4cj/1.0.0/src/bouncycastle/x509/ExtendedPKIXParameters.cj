// ExtendedPKIXParameters.cj — 自动翻译
// 源: org.bouncycastle.x509.ExtendedPKIXParameters
// 模块: bouncycastle::x509

use bouncycastle::jce::cert::CertSelector
use bouncycastle::jce::cert::CertStore
use bouncycastle::jce::cert::CollectionCertStoreParameters
use bouncycastle::jce::cert::LDAPCertStoreParameters
use bouncycastle::jce::cert::PKIXParameters
use bouncycastle::jce::cert::TrustAnchor
use bouncycastle::jce::cert::X509CertSelector
use bouncycastle::util::Selector
use bouncycastle::util::Store
use std::collection
use std::security

class extends {

    static public func getInstance(pkixParams: PKIXParameters): ExtendedPKIXParameters {
    var params: ExtendedPKIXParameters
    try        {
            params = new ExtendedPKIXParameters(pkixParams.getTrustAnchors());
        }
    catch (Exception e)        {
            // cannot happen
            throw new RuntimeException(e.getMessage());
        }
    params.setParams(pkixParams)
    return params
    }

    public func setParams(params: PKIXParameters) {
    setDate(params.getDate())
    setCertPathCheckers(params.getCertPathCheckers())
    setCertStores(params.getCertStores())
    setAnyPolicyInhibited(params.isAnyPolicyInhibited())
    setExplicitPolicyRequired(params.isExplicitPolicyRequired())
    setPolicyMappingInhibited(params.isPolicyMappingInhibited())
    setRevocationEnabled(params.isRevocationEnabled())
    setInitialPolicies(params.getInitialPolicies())
    setPolicyQualifiersRejected(params.getPolicyQualifiersRejected())
    setSigProvider(params.getSigProvider())
    setTargetCertConstraints(params.getTargetCertConstraints())
    try        {
            setTrustAnchors(params.getTrustAnchors());
        }
    catch (Exception e)        {
            // cannot happen
            throw new RuntimeException(e.getMessage());
        }
    if (params instanceof ExtendedPKIXParameters)        {
            ExtendedPKIXParameters _params = (ExtendedPKIXParameters) params;
            validityModel = _params.validityModel;
            useDeltas = _params.useDeltas;
            additionalLocationsEnabled = _params.additionalLocationsEnabled;
            selector = _params.selector == null ? null
                : (Selector) _params.selector.clone();
            stores = new ArrayList(_params.stores);
            additionalStores = new ArrayList(_params.additionalStores);
            trustedACIssuers = new HashSet(_params.trustedACIssuers);
            prohibitedACAttributes = new HashSet(_params.prohibitedACAttributes);
            necessaryACAttributes = new HashSet(_params.necessaryACAttributes);
            attrCertCheckers = new HashSet(_params.attrCertCheckers) {
    }
    }

    public func isUseDeltasEnabled(): Bool {
    return useDeltas
    }

    public func setUseDeltasEnabled(useDeltas: Bool) {
    this.useDeltas = useDeltas
    }

    public func getValidityModel(): Int64 {
    return validityModel
    }

    public func setCertStores(stores: Array) {
    if (stores != null)        {
            Iterator it = stores.iterator();
            while (it.hasNext())
            {
                addCertStore((CertStore)it.next()) {
        ;
            }
    }
    }

    public func setStores(stores: Array) {
    if (stores == null)        {
            this.stores = new ArrayList() {
    }
    else        {
            for (Iterator i = stores.iterator(); i.hasNext();)
            {
                if (!(i.next() instanceof Store))
                {
                    throw new ClassCastException(
                        "All elements of list must be "
                            + "of type org.bouncycastle.util.Store.");
                }
            }
            this.stores = new ArrayList(stores);
        }
    }

    public func addStore(store: Store) {
    if (stores != null)        {
            stores.add(store) {
    }
    }

    public func addAddionalStore(store: Store) {
    if (store != null)        {
            additionalStores.add(store) {
    }
    }

    public func getAdditionalStores(): Array {
    return Collections.unmodifiableList(additionalStores)
    }

    public func getStores(): Array {
    return Collections.unmodifiableList(new ArrayList(stores))
    }

    public func setValidityModel(validityModel: Int64) {
    this.validityModel = validityModel
    }

    public func clone(): Any {
    var params: ExtendedPKIXParameters
    try        {
            params = new ExtendedPKIXParameters(getTrustAnchors());
        }
    catch (Exception e)        {
            // cannot happen
            throw new RuntimeException(e.getMessage());
        }
    params.setParams(this)
    return params
    }

    public func isAdditionalLocationsEnabled(): Bool {
    return additionalLocationsEnabled
    }

    public func setAdditionalLocationsEnabled(enabled: Bool) {
    additionalLocationsEnabled = enabled
    }

    public func getTargetConstraints(): Selector {
    if (selector != null)        {
            return (Selector) selector.clone() {
    }
    else        {
            return null;
        }
    }

    public func setTargetConstraints(selector: Selector) {
    if (selector != null)        {
            this.selector = (Selector) selector.clone() {
    }
    else        {
            this.selector = null;
        }
    }

    public func setTargetCertConstraints(selector: CertSelector) {
    super.setTargetCertConstraints(selector)
    if (selector != null)        {
            this.selector = X509CertStoreSelector
                .getInstance((X509CertSelector) selector) {
    }
    else        {
            this.selector = null;
        }
    }

    public func getTrustedACIssuers(): HashSet {
    return Collections.unmodifiableSet(trustedACIssuers)
    }

    public func setTrustedACIssuers(trustedACIssuers: HashSet) {
    if (trustedACIssuers == null)        {
            this.trustedACIssuers.clear() {
        ;
            return
    }
    var it = trustedACIssuers.iterator()
    while (it.hasNext()) {
        instanceof TrustAnchor))            {
                throw new ClassCastException("All elements of set must be "
                    + "of type " + TrustAnchor.class.name + ".");
            }
        )        {
            if (!(it.next(
    }
    this.trustedACIssuers.clear()
    this.trustedACIssuers.appendAll(trustedACIssuers)
    }

    public func getNecessaryACAttributes(): HashSet {
    return Collections.unmodifiableSet(necessaryACAttributes)
    }

    public func setNecessaryACAttributes(necessaryACAttributes: HashSet) {
    if (necessaryACAttributes == null)        {
            this.necessaryACAttributes.clear() {
        ;
            return
    }
    var it = necessaryACAttributes.iterator()
    while (it.hasNext()) {
        instanceof String))            {
                throw new ClassCastException("All elements of set must be "
                    + "of type String.");
            }
        )        {
            if (!(it.next(
    }
    this.necessaryACAttributes.clear()
    this.necessaryACAttributes.appendAll(necessaryACAttributes)
    }

    public func getProhibitedACAttributes(): HashSet {
    return prohibitedACAttributes
    }

    public func setProhibitedACAttributes(prohibitedACAttributes: HashSet) {
    if (prohibitedACAttributes == null)        {
            this.prohibitedACAttributes.clear() {
        ;
            return
    }
    var it = prohibitedACAttributes.iterator()
    while (it.hasNext()) {
        instanceof String))            {
                throw new ClassCastException("All elements of set must be "
                    + "of type String.");
            }
        )        {
            if (!(it.next(
    }
    this.prohibitedACAttributes.clear()
    this.prohibitedACAttributes.appendAll(prohibitedACAttributes)
    }

    public func getAttrCertCheckers(): HashSet {
    return Collections.unmodifiableSet(attrCertCheckers)
    }

    public func setAttrCertCheckers(attrCertCheckers: HashSet) {
    if (attrCertCheckers == null)        {
            this.attrCertCheckers.clear() {
        ;
            return
    }
    var it = attrCertCheckers.iterator()
    while (it.hasNext()) {
        instanceof PKIXAttrCertChecker))            {
                throw new ClassCastException("All elements of set must be "
                    + "of type " + PKIXAttrCertChecker.class.name + ".");
            }
        )        {
            if (!(it.next(
    }
    this.attrCertCheckers.clear()
    this.attrCertCheckers.appendAll(attrCertCheckers)
    }

}