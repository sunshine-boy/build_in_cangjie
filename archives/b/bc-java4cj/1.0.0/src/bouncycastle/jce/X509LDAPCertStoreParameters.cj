// X509LDAPCertStoreParameters.cj — 自动翻译
// 源: org.bouncycastle.jce.X509LDAPCertStoreParameters
// 模块: bouncycastle::jce

use bouncycastle::x509::X509StoreParameters
use std::security

class X509LDAPCertStoreParameters {

    public func setUserCertificateAttribute(userCertificateAttribute: String): Builder {
    this.userCertificateAttribute = userCertificateAttribute
    return this
    }

    public func setCACertificateAttribute(cACertificateAttribute: String): Builder {
    this.cACertificateAttribute = cACertificateAttribute
    return this
    }

    public func setCrossCertificateAttribute(crossCertificateAttribute: String): Builder {
    this.crossCertificateAttribute = crossCertificateAttribute
    return this
    }

    public func setCertificateRevocationListAttribute(certificateRevocationListAttribute: String): Builder {
    this.certificateRevocationListAttribute = certificateRevocationListAttribute
    return this
    }

    public func setDeltaRevocationListAttribute(deltaRevocationListAttribute: String): Builder {
    this.deltaRevocationListAttribute = deltaRevocationListAttribute
    return this
    }

    public func setAuthorityRevocationListAttribute(authorityRevocationListAttribute: String): Builder {
    this.authorityRevocationListAttribute = authorityRevocationListAttribute
    return this
    }

    public func setAttributeCertificateAttributeAttribute(attributeCertificateAttributeAttribute: String): Builder {
    this.attributeCertificateAttributeAttribute = attributeCertificateAttributeAttribute
    return this
    }

    public func setAACertificateAttribute(aACertificateAttribute: String): Builder {
    this.aACertificateAttribute = aACertificateAttribute
    return this
    }

    public func setAttributeDescriptorCertificateAttribute(attributeDescriptorCertificateAttribute: String): Builder {
    this.attributeDescriptorCertificateAttribute = attributeDescriptorCertificateAttribute
    return this
    }

    public func setAttributeCertificateRevocationListAttribute(attributeCertificateRevocationListAttribute: String): Builder {
    this.attributeCertificateRevocationListAttribute = attributeCertificateRevocationListAttribute
    return this
    }

    public func setAttributeAuthorityRevocationListAttribute(attributeAuthorityRevocationListAttribute: String): Builder {
    this.attributeAuthorityRevocationListAttribute = attributeAuthorityRevocationListAttribute
    return this
    }

    public func setLdapUserCertificateAttributeName(ldapUserCertificateAttributeName: String): Builder {
    this.ldapUserCertificateAttributeName = ldapUserCertificateAttributeName
    return this
    }

    public func setLdapCACertificateAttributeName(ldapCACertificateAttributeName: String): Builder {
    this.ldapCACertificateAttributeName = ldapCACertificateAttributeName
    return this
    }

    public func setLdapCrossCertificateAttributeName(ldapCrossCertificateAttributeName: String): Builder {
    this.ldapCrossCertificateAttributeName = ldapCrossCertificateAttributeName
    return this
    }

    public func setLdapCertificateRevocationListAttributeName(ldapCertificateRevocationListAttributeName: String): Builder {
    this.ldapCertificateRevocationListAttributeName = ldapCertificateRevocationListAttributeName
    return this
    }

    public func setLdapDeltaRevocationListAttributeName(ldapDeltaRevocationListAttributeName: String): Builder {
    this.ldapDeltaRevocationListAttributeName = ldapDeltaRevocationListAttributeName
    return this
    }

    public func setLdapAuthorityRevocationListAttributeName(ldapAuthorityRevocationListAttributeName: String): Builder {
    this.ldapAuthorityRevocationListAttributeName = ldapAuthorityRevocationListAttributeName
    return this
    }

    public func setLdapAttributeCertificateAttributeAttributeName(ldapAttributeCertificateAttributeAttributeName: String): Builder {
    this.ldapAttributeCertificateAttributeAttributeName = ldapAttributeCertificateAttributeAttributeName
    return this
    }

    public func setLdapAACertificateAttributeName(ldapAACertificateAttributeName: String): Builder {
    this.ldapAACertificateAttributeName = ldapAACertificateAttributeName
    return this
    }

    public func setLdapAttributeDescriptorCertificateAttributeName(ldapAttributeDescriptorCertificateAttributeName: String): Builder {
    this.ldapAttributeDescriptorCertificateAttributeName = ldapAttributeDescriptorCertificateAttributeName
    return this
    }

    public func setLdapAttributeCertificateRevocationListAttributeName(ldapAttributeCertificateRevocationListAttributeName: String): Builder {
    this.ldapAttributeCertificateRevocationListAttributeName = ldapAttributeCertificateRevocationListAttributeName
    return this
    }

    public func setLdapAttributeAuthorityRevocationListAttributeName(ldapAttributeAuthorityRevocationListAttributeName: String): Builder {
    this.ldapAttributeAuthorityRevocationListAttributeName = ldapAttributeAuthorityRevocationListAttributeName
    return this
    }

    public func setUserCertificateSubjectAttributeName(userCertificateSubjectAttributeName: String): Builder {
    this.userCertificateSubjectAttributeName = userCertificateSubjectAttributeName
    return this
    }

    public func setCACertificateSubjectAttributeName(cACertificateSubjectAttributeName: String): Builder {
    this.cACertificateSubjectAttributeName = cACertificateSubjectAttributeName
    return this
    }

    public func setCrossCertificateSubjectAttributeName(crossCertificateSubjectAttributeName: String): Builder {
    this.crossCertificateSubjectAttributeName = crossCertificateSubjectAttributeName
    return this
    }

    public func setCertificateRevocationListIssuerAttributeName(certificateRevocationListIssuerAttributeName: String): Builder {
    this.certificateRevocationListIssuerAttributeName = certificateRevocationListIssuerAttributeName
    return this
    }

    public func setDeltaRevocationListIssuerAttributeName(deltaRevocationListIssuerAttributeName: String): Builder {
    this.deltaRevocationListIssuerAttributeName = deltaRevocationListIssuerAttributeName
    return this
    }

    public func setAuthorityRevocationListIssuerAttributeName(authorityRevocationListIssuerAttributeName: String): Builder {
    this.authorityRevocationListIssuerAttributeName = authorityRevocationListIssuerAttributeName
    return this
    }

    public func setAttributeCertificateAttributeSubjectAttributeName(attributeCertificateAttributeSubjectAttributeName: String): Builder {
    this.attributeCertificateAttributeSubjectAttributeName = attributeCertificateAttributeSubjectAttributeName
    return this
    }

    public func setAACertificateSubjectAttributeName(aACertificateSubjectAttributeName: String): Builder {
    this.aACertificateSubjectAttributeName = aACertificateSubjectAttributeName
    return this
    }

    public func setAttributeDescriptorCertificateSubjectAttributeName(attributeDescriptorCertificateSubjectAttributeName: String): Builder {
    this.attributeDescriptorCertificateSubjectAttributeName = attributeDescriptorCertificateSubjectAttributeName
    return this
    }

    public func setAttributeCertificateRevocationListIssuerAttributeName(attributeCertificateRevocationListIssuerAttributeName: String): Builder {
    this.attributeCertificateRevocationListIssuerAttributeName = attributeCertificateRevocationListIssuerAttributeName
    return this
    }

    public func setAttributeAuthorityRevocationListIssuerAttributeName(attributeAuthorityRevocationListIssuerAttributeName: String): Builder {
    this.attributeAuthorityRevocationListIssuerAttributeName = attributeAuthorityRevocationListIssuerAttributeName
    return this
    }

    public func setSearchForSerialNumberIn(searchForSerialNumberIn: String): Builder {
    this.searchForSerialNumberIn = searchForSerialNumberIn
    return this
    }

    public func build(): X509LDAPCertStoreParameters {
    if (ldapUserCertificateAttributeName == null   // migrate to setters                || ldapCACertificateAttributeName == null                || ldapCrossCertificateAttributeName == null                || ldapCertificateRevocationListAttributeName == null                || ldapDeltaRevocationListAttributeName == null                || ldapAuthorityRevocationListAttributeName == null                || ldapAttributeCertificateAttributeAttributeName == null                || ldapAACertificateAttributeName == null                || ldapAttributeDescriptorCertificateAttributeName == null                || ldapAttributeCertificateRevocationListAttributeName == null                || ldapAttributeAuthorityRevocationListAttributeName == null                || userCertificateSubjectAttributeName == null                || cACertificateSubjectAttributeName == null                || crossCertificateSubjectAttributeName == null                || certificateRevocationListIssuerAttributeName == null                || deltaRevocationListIssuerAttributeName == null                || authorityRevocationListIssuerAttributeName == null                || attributeCertificateAttributeSubjectAttributeName == null                || aACertificateSubjectAttributeName == null                || attributeDescriptorCertificateSubjectAttributeName == null                || attributeCertificateRevocationListIssuerAttributeName == null                || attributeAuthorityRevocationListIssuerAttributeName == null)            {
                throw new IllegalArgumentException(
                    "Necessary parameters not specified.") {
    }
    return X509LDAPCertStoreParameters(this)
    }

    public func clone(): Any {
    return this
    }

    public func equal(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof X509LDAPCertStoreParameters)) {
        return false
    }
    let params: X509LDAPCertStoreParameters = (o as X509LDAPCertStoreParameters)
    return checkField(ldapURL, params.ldapURL)            && checkField(baseDN, params.baseDN)            && checkField(userCertificateAttribute, params.userCertificateAttribute)            && checkField(cACertificateAttribute, params.cACertificateAttribute)            && checkField(crossCertificateAttribute, params.crossCertificateAttribute)            && checkField(certificateRevocationListAttribute, params.certificateRevocationListAttribute)            && checkField(deltaRevocationListAttribute, params.deltaRevocationListAttribute)            && checkField(authorityRevocationListAttribute, params.authorityRevocationListAttribute)            && checkField(attributeCertificateAttributeAttribute, params.attributeCertificateAttributeAttribute)            && checkField(aACertificateAttribute, params.aACertificateAttribute)            && checkField(attributeDescriptorCertificateAttribute, params.attributeDescriptorCertificateAttribute)            && checkField(attributeCertificateRevocationListAttribute, params.attributeCertificateRevocationListAttribute)            && checkField(attributeAuthorityRevocationListAttribute, params.attributeAuthorityRevocationListAttribute)            && checkField(ldapUserCertificateAttributeName, params.ldapUserCertificateAttributeName)            && checkField(ldapCACertificateAttributeName, params.ldapCACertificateAttributeName)            && checkField(ldapCrossCertificateAttributeName, params.ldapCrossCertificateAttributeName)            && checkField(ldapCertificateRevocationListAttributeName, params.ldapCertificateRevocationListAttributeName)            && checkField(ldapDeltaRevocationListAttributeName, params.ldapDeltaRevocationListAttributeName)            && checkField(ldapAuthorityRevocationListAttributeName, params.ldapAuthorityRevocationListAttributeName)            && checkField(ldapAttributeCertificateAttributeAttributeName, params.ldapAttributeCertificateAttributeAttributeName)            && checkField(ldapAACertificateAttributeName, params.ldapAACertificateAttributeName)            && checkField(ldapAttributeDescriptorCertificateAttributeName, params.ldapAttributeDescriptorCertificateAttributeName)            && checkField(ldapAttributeCertificateRevocationListAttributeName, params.ldapAttributeCertificateRevocationListAttributeName)            && checkField(ldapAttributeAuthorityRevocationListAttributeName, params.ldapAttributeAuthorityRevocationListAttributeName)            && checkField(userCertificateSubjectAttributeName, params.userCertificateSubjectAttributeName)            && checkField(cACertificateSubjectAttributeName, params.cACertificateSubjectAttributeName)            && checkField(crossCertificateSubjectAttributeName, params.crossCertificateSubjectAttributeName)            && checkField(certificateRevocationListIssuerAttributeName, params.certificateRevocationListIssuerAttributeName)            && checkField(deltaRevocationListIssuerAttributeName, params.deltaRevocationListIssuerAttributeName)            && checkField(authorityRevocationListIssuerAttributeName, params.authorityRevocationListIssuerAttributeName)            && checkField(attributeCertificateAttributeSubjectAttributeName, params.attributeCertificateAttributeSubjectAttributeName)            && checkField(aACertificateSubjectAttributeName, params.aACertificateSubjectAttributeName)            && checkField(attributeDescriptorCertificateSubjectAttributeName, params.attributeDescriptorCertificateSubjectAttributeName)            && checkField(attributeCertificateRevocationListIssuerAttributeName, params.attributeCertificateRevocationListIssuerAttributeName)            && checkField(attributeAuthorityRevocationListIssuerAttributeName, params.attributeAuthorityRevocationListIssuerAttributeName)            && checkField(searchForSerialNumberIn, params.searchForSerialNumberIn)
    }

    public func checkField(o1: Any, o2: Any): Bool {
    if (o1 == o2) {
        return true
    }
    if (o1 == null) {
        return false
    }
    return o1 == o2
    }

    public func hashCode(): Int64 {
    let hash: Int64 = 0
    hash = addHashCode(hash, userCertificateAttribute)
    hash = addHashCode(hash, cACertificateAttribute)
    hash = addHashCode(hash, crossCertificateAttribute)
    hash = addHashCode(hash, certificateRevocationListAttribute)
    hash = addHashCode(hash, deltaRevocationListAttribute)
    hash = addHashCode(hash, authorityRevocationListAttribute)
    hash = addHashCode(hash, attributeCertificateAttributeAttribute)
    hash = addHashCode(hash, aACertificateAttribute)
    hash = addHashCode(hash, attributeDescriptorCertificateAttribute)
    hash = addHashCode(hash, attributeCertificateRevocationListAttribute)
    hash = addHashCode(hash, attributeAuthorityRevocationListAttribute)
    hash = addHashCode(hash, ldapUserCertificateAttributeName)
    hash = addHashCode(hash, ldapCACertificateAttributeName)
    hash = addHashCode(hash, ldapCrossCertificateAttributeName)
    hash = addHashCode(hash, ldapCertificateRevocationListAttributeName)
    hash = addHashCode(hash, ldapDeltaRevocationListAttributeName)
    hash = addHashCode(hash, ldapAuthorityRevocationListAttributeName)
    hash = addHashCode(hash, ldapAttributeCertificateAttributeAttributeName)
    hash = addHashCode(hash, ldapAACertificateAttributeName)
    hash = addHashCode(hash, ldapAttributeDescriptorCertificateAttributeName)
    hash = addHashCode(hash, ldapAttributeCertificateRevocationListAttributeName)
    hash = addHashCode(hash, ldapAttributeAuthorityRevocationListAttributeName)
    hash = addHashCode(hash, userCertificateSubjectAttributeName)
    hash = addHashCode(hash, cACertificateSubjectAttributeName)
    hash = addHashCode(hash, crossCertificateSubjectAttributeName)
    hash = addHashCode(hash, certificateRevocationListIssuerAttributeName)
    hash = addHashCode(hash, deltaRevocationListIssuerAttributeName)
    hash = addHashCode(hash, authorityRevocationListIssuerAttributeName)
    hash = addHashCode(hash, attributeCertificateAttributeSubjectAttributeName)
    hash = addHashCode(hash, aACertificateSubjectAttributeName)
    hash = addHashCode(hash, attributeDescriptorCertificateSubjectAttributeName)
    hash = addHashCode(hash, attributeCertificateRevocationListIssuerAttributeName)
    hash = addHashCode(hash, attributeAuthorityRevocationListIssuerAttributeName)
    hash = addHashCode(hash, searchForSerialNumberIn)
    return hash
    }

    public func addHashCode(hashCode: Int64, o: Any): Int64 {
    return (if((hashCode * 29) + (o == null) { 0 } else { o.hash()) })
    }

    public func getAACertificateAttribute(): String {
    return aACertificateAttribute
    }

    public func getAACertificateSubjectAttributeName(): String {
    return aACertificateSubjectAttributeName
    }

    public func getAttributeAuthorityRevocationListAttribute(): String {
    return attributeAuthorityRevocationListAttribute
    }

    public func getAttributeAuthorityRevocationListIssuerAttributeName(): String {
    return attributeAuthorityRevocationListIssuerAttributeName
    }

    public func getAttributeCertificateAttributeAttribute(): String {
    return attributeCertificateAttributeAttribute
    }

    public func getAttributeCertificateAttributeSubjectAttributeName(): String {
    return attributeCertificateAttributeSubjectAttributeName
    }

    public func getAttributeCertificateRevocationListAttribute(): String {
    return attributeCertificateRevocationListAttribute
    }

    public func getAttributeCertificateRevocationListIssuerAttributeName(): String {
    return attributeCertificateRevocationListIssuerAttributeName
    }

    public func getAttributeDescriptorCertificateAttribute(): String {
    return attributeDescriptorCertificateAttribute
    }

    public func getAttributeDescriptorCertificateSubjectAttributeName(): String {
    return attributeDescriptorCertificateSubjectAttributeName
    }

    public func getAuthorityRevocationListAttribute(): String {
    return authorityRevocationListAttribute
    }

    public func getAuthorityRevocationListIssuerAttributeName(): String {
    return authorityRevocationListIssuerAttributeName
    }

    public func getBaseDN(): String {
    return baseDN
    }

    public func getCACertificateAttribute(): String {
    return cACertificateAttribute
    }

    public func getCACertificateSubjectAttributeName(): String {
    return cACertificateSubjectAttributeName
    }

    public func getCertificateRevocationListAttribute(): String {
    return certificateRevocationListAttribute
    }

    public func getCertificateRevocationListIssuerAttributeName(): String {
    return certificateRevocationListIssuerAttributeName
    }

    public func getCrossCertificateAttribute(): String {
    return crossCertificateAttribute
    }

    public func getCrossCertificateSubjectAttributeName(): String {
    return crossCertificateSubjectAttributeName
    }

    public func getDeltaRevocationListAttribute(): String {
    return deltaRevocationListAttribute
    }

    public func getDeltaRevocationListIssuerAttributeName(): String {
    return deltaRevocationListIssuerAttributeName
    }

    public func getLdapAACertificateAttributeName(): String {
    return ldapAACertificateAttributeName
    }

    public func getLdapAttributeAuthorityRevocationListAttributeName(): String {
    return ldapAttributeAuthorityRevocationListAttributeName
    }

    public func getLdapAttributeCertificateAttributeAttributeName(): String {
    return ldapAttributeCertificateAttributeAttributeName
    }

    public func getLdapAttributeCertificateRevocationListAttributeName(): String {
    return ldapAttributeCertificateRevocationListAttributeName
    }

    public func getLdapAttributeDescriptorCertificateAttributeName(): String {
    return ldapAttributeDescriptorCertificateAttributeName
    }

    public func getLdapAuthorityRevocationListAttributeName(): String {
    return ldapAuthorityRevocationListAttributeName
    }

    public func getLdapCACertificateAttributeName(): String {
    return ldapCACertificateAttributeName
    }

    public func getLdapCertificateRevocationListAttributeName(): String {
    return ldapCertificateRevocationListAttributeName
    }

    public func getLdapCrossCertificateAttributeName(): String {
    return ldapCrossCertificateAttributeName
    }

    public func getLdapDeltaRevocationListAttributeName(): String {
    return ldapDeltaRevocationListAttributeName
    }

    public func getLdapURL(): String {
    return ldapURL
    }

    public func getLdapUserCertificateAttributeName(): String {
    return ldapUserCertificateAttributeName
    }

    public func getSearchForSerialNumberIn(): String {
    return searchForSerialNumberIn
    }

    public func getUserCertificateAttribute(): String {
    return userCertificateAttribute
    }

    public func getUserCertificateSubjectAttributeName(): String {
    return userCertificateSubjectAttributeName
    }

    static public func getInstance(params: LDAPCertStoreParameters): X509LDAPCertStoreParameters {
    let server: String = "ldap://" + params.getServerName() + ":" + params.getPort()
    let _params: X509LDAPCertStoreParameters = new Builder(server, "").build()
    return _params
    }

}