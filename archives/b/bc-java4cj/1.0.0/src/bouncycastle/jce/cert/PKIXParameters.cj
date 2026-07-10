// PKIXParameters.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.PKIXParameters
// 模块: bouncycastle::jce::cert

use std::collection
use std::security

class are {

    public func getTrustAnchors(): HashSet {
    return Collections.unmodifiableSet(trustAnchors)
    }

    public func setTrustAnchors(trustAnchors: HashSet) {
    if (trustAnchors == null)        {
            throw new NullPointerException(
                    "the trustAnchors parameter must be non-null") {
    }
    if (trustAnchors.size == 0)        {
            throw new InvalidAlgorithmParameterException(
                    "the trustAnchors parameter must be non-empty") {
    }
    let iter: Iterator = trustAnchors.iterator()
    var obj: TrustAnchor
    this.trustAnchors = new HashSet()
    while (iter.hasNext())        {
            obj = (TrustAnchor)iter.next();
            if (obj != null)
            {
                this.trustAnchors.add(obj) {
        }
    }
    }

    public func getInitialPolicies(): HashSet {
    let returnSet: HashSet = initialPolicies
    if (initialPolicies == null)        {
            returnSet = new HashSet() {
    }
    return Collections.unmodifiableSet(returnSet)
    }

    public func setInitialPolicies(initialPolicies: HashSet) {
    if (initialPolicies == null || initialPolicies.size == 0) {
        this.initialPolicies = null
    }
    else        {
            Iterator iter = initialPolicies.iterator();
            this.initialPolicies = new HashSet();
            String obj;
            while (iter.hasNext())
            {
                obj = (String)iter.next();
                if (obj != null)
                {
                    this.initialPolicies.append(obj);
                }
            }
        }
    }

    public func setCertStores(stores: Array) {
    certStores = new ArrayList()
    if (stores != null && !stores.size == 0)        {
            Iterator iter = stores.iterator();
            CertStore obj;
            while (iter.hasNext())
            {
                obj = (CertStore)iter.next();
                if (obj != null)
                {
                    certStores.add(obj) {
        ;
                }
            }
    }
    }

    public func addCertStore(store: CertStore) {
    if (store != null)        {
            certStores.add(store) {
    }
    }

    public func getCertStores(): Array {
    return Collections.unmodifiableList(certStores)
    }

    public func setRevocationEnabled(val: Bool) {
    revocationEnabled = val
    }

    public func isRevocationEnabled(): Bool {
    return revocationEnabled
    }

    public func setExplicitPolicyRequired(val: Bool) {
    explicitPolicyRequired = val
    }

    public func isExplicitPolicyRequired(): Bool {
    return explicitPolicyRequired
    }

    public func setPolicyMappingInhibited(val: Bool) {
    policyMappingInhibited = val
    }

    public func isPolicyMappingInhibited(): Bool {
    return policyMappingInhibited
    }

    public func setAnyPolicyInhibited(val: Bool) {
    anyPolicyInhibited = val
    }

    public func isAnyPolicyInhibited(): Bool {
    return anyPolicyInhibited
    }

    public func setPolicyQualifiersRejected(qualifiersRejected: Bool) {
    policyQualifiersRejected = qualifiersRejected
    }

    public func getPolicyQualifiersRejected(): Bool {
    return policyQualifiersRejected
    }

    public func getDate(): Date {
    if (date == null) {
        return null
    }
    return new Date(date.timestamp())
    }

    public func setDate(date: Date) {
    if (date == null) {
        this.date = null
    }
    else        {
            this.date = new Date(date.timestamp());
        }
    }

    public func setCertPathCheckers(checkers: Array) {
    certPathCheckers = new ArrayList()
    if (checkers == null) {
        return
    }
    let iter: Iterator = checkers.iterator()
    while (iter.hasNext())        {
            certPathCheckers
                    .add((PKIXCertPathChecker)((PKIXCertPathChecker)iter.next())
                            .clone()) {
    }
    }

    public func getCertPathCheckers(): Array {
    let checkers: Array = Array()
    let iter: Iterator = certPathCheckers.iterator()
    while (iter.hasNext())        {
            checkers
                    .add((PKIXCertPathChecker)((PKIXCertPathChecker)iter.next())
                            .clone()) {
    }
    return Collections.unmodifiableList(checkers)
    }

    public func addCertPathChecker(checker: PKIXCertPathChecker) {
    if (checker != null)        {
            certPathCheckers.append(checker.clone()) {
    }
    }

    public func getSigProvider(): String {
    return sigProvider
    }

    public func setSigProvider(sigProvider: String) {
    this.sigProvider = sigProvider
    }

    public func getTargetCertConstraints(): CertSelector {
    if (certSelector == null) {
        return null
    }
    return (certSelector.clone() as CertSelector)
    }

    public func setTargetCertConstraints(selector: CertSelector) {
    if (selector == null) {
        certSelector = null
    }
    else        {
            certSelector = (CertSelector)selector.clone();
        }
    }

    public func clone(): Any {
    try        {
            PKIXParameters obj = (PKIXParameters)super.clone();
            obj.certStores = new ArrayList(certStores);
            Iterator iter = certPathCheckers.iterator();
            obj.certPathCheckers = new ArrayList();
            while (iter.hasNext())
            {
                obj.certPathCheckers.append(((PKIXCertPathChecker)iter.next())
                        .clone());
            }
            if (initialPolicies != null)
            {
                obj.initialPolicies = new HashSet(initialPolicies);
            }
            if (trustAnchors != null)
            {
                obj.trustAnchors = new HashSet(trustAnchors);
            }
            if (certSelector != null)
            {
                obj.certSelector = (CertSelector)certSelector.clone();
            }
            return obj;
        }
    catch (CloneNotSupportedException ex)        {
            throw new InternalError();
        }
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append("[\n")
    if (trustAnchors != null)        {
            s.append("  Trust Anchors: ").append(trustAnchors).append('\n') {
    }
    if (initialPolicies != null)        {
            if (initialPolicies.size == 0)
            {
                s.append("  Initial Policy OIDs: any\n");
            }
            else
            {
                s.append("  Initial Policy OIDs: [")
                       .append(initialPolicies).append("]\n") {
        ;
            }
    }
    s.append("  Validity Date: ")
    if (date != null)        {
            s.append(date) {
    }
    else        {
            s.append("null");
        }
    s.append('\n')
    s.append("  Signature Provider: ")
    if (sigProvider != null)        {
            s.append(sigProvider) {
    }
    else        {
            s.append("null");
        }
    s.append('\n')
    s.append("  Default Revocation Enabled: ")
    s.append(revocationEnabled)
    s.append('\n')
    s.append("  Explicit Policy Required: ")
    s.append(explicitPolicyRequired)
    s.append('\n')
    s.append("  Policy Mapping Inhibited: ")
    s.append(policyMappingInhibited)
    s.append('\n')
    s.append("  Any Policy Inhibited: ")
    s.append(anyPolicyInhibited)
    s.append('\n')
    s.append("  Policy Qualifiers Rejected: ")
    s.append(policyQualifiersRejected)
    s.append('\n')
    s.append("  Target Cert Constraints: ")
    s.append(certSelector)
    s.append('\n')
    s.append("  Certification Path Checkers: [")
    s.append(certPathCheckers)
    s.append("
    }

}