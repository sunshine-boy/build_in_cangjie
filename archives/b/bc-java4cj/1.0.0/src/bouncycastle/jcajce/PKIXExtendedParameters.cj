// PKIXExtendedParameters.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PKIXExtendedParameters
// 模块: bouncycastle::jcajce

use bouncycastle::asn1::x509::GeneralName
use std::collection
use std::security

class extends {

    public func addCertificateStore(store: PKIXCertStore): Builder {
    extraCertStores.append(store)
    return this
    }

    public func addNamedCertificateStore(issuerAltName: GeneralName, store: PKIXCertStore): Builder {
    namedCertificateStoreMap.put(issuerAltName, store)
    return this
    }

    public func addCRLStore(store: PKIXCRLStore): Builder {
    extraCRLStores.append(store)
    return this
    }

    public func addNamedCRLStore(issuerAltName: GeneralName, store: PKIXCRLStore): Builder {
    namedCRLStoreMap.put(issuerAltName, store)
    return this
    }

    public func setTargetConstraints(selector: PKIXCertStoreSelector): Builder {
    targetConstraints = selector
    return this
    }

    public func setUseDeltasEnabled(useDeltas: Bool): Builder {
    this.useDeltas = useDeltas
    return this
    }

    public func setValidityModel(validityModel: Int64): Builder {
    this.validityModel = validityModel
    return this
    }

    public func setTrustAnchor(trustAnchor: TrustAnchor): Builder {
    this.trustAnchors = Collections.singleton(trustAnchor)
    return this
    }

    public func setTrustAnchors(trustAnchors: HashSet): Builder {
    this.trustAnchors = trustAnchors
    return this
    }

    public func setRevocationEnabled(revocationEnabled: Bool) {
    this.revocationEnabled = revocationEnabled
    }

    public func build(): PKIXExtendedParameters {
    return PKIXExtendedParameters(this)
    }

    public func getCertificateStores(): Array {
    return extraCertStores
    }

    public func getNamedCertificateStoreMap(): HashMap {
    return namedCertificateStoreMap
    }

    public func getCRLStores(): Array {
    return extraCRLStores
    }

    public func getNamedCRLStoreMap(): HashMap {
    return namedCRLStoreMap
    }

    public func getValidityDate(): Date {
    return (if(null == validityDate) { null } else { new Date(validityDate.timestamp()) })
    }

    public func getDate(): Date {
    return new Date(date.timestamp())
    }

    public func isUseDeltasEnabled(): Bool {
    return useDeltas
    }

    public func getValidityModel(): Int64 {
    return validityModel
    }

    public func clone(): Any {
    return this
    }

    public func getTargetConstraints(): PKIXCertStoreSelector {
    return targetConstraints
    }

    public func getTrustAnchors(): HashSet {
    return trustAnchors
    }

    public func getInitialPolicies(): HashSet {
    return baseParameters.getInitialPolicies()
    }

    public func getSigProvider(): String {
    return baseParameters.getSigProvider()
    }

    public func isExplicitPolicyRequired(): Bool {
    return baseParameters.isExplicitPolicyRequired()
    }

    public func isAnyPolicyInhibited(): Bool {
    return baseParameters.isAnyPolicyInhibited()
    }

    public func isPolicyMappingInhibited(): Bool {
    return baseParameters.isPolicyMappingInhibited()
    }

    public func getCertPathCheckers(): Array {
    return baseParameters.getCertPathCheckers()
    }

    public func getCertStores(): Array {
    return baseParameters.getCertStores()
    }

    public func isRevocationEnabled(): Bool {
    return revocationEnabled
    }

    public func getPolicyQualifiersRejected(): Bool {
    return baseParameters.getPolicyQualifiersRejected()
    }

}