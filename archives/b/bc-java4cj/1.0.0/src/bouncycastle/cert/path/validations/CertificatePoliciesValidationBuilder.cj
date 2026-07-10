// CertificatePoliciesValidationBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.path.validations.CertificatePoliciesValidationBuilder
// 模块: bouncycastle::cert::path::validations

use bouncycastle::cert::path::CertPath

class CertificatePoliciesValidationBuilder {

    public func setAnyPolicyInhibited(anyPolicyInhibited: Bool) {
    isAnyPolicyInhibited = anyPolicyInhibited
    }

    public func setExplicitPolicyRequired(explicitPolicyRequired: Bool) {
    isExplicitPolicyRequired = explicitPolicyRequired
    }

    public func setPolicyMappingInhibited(policyMappingInhibited: Bool) {
    isPolicyMappingInhibited = policyMappingInhibited
    }

    public func build(pathLen: Int64): CertificatePoliciesValidation {
    return CertificatePoliciesValidation(pathLen, isExplicitPolicyRequired, isAnyPolicyInhibited, isPolicyMappingInhibited)
    }

}