// ToBeSignedCertificate.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.ToBeSignedCertificate
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::ieee1609dot2::basetypes::CrlSeries
use bouncycastle::oer::its::ieee1609dot2::basetypes::GeographicRegion
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId3
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicEncryptionKey
use bouncycastle::oer::its::ieee1609dot2::basetypes::SequenceOfPsidSsp
use bouncycastle::oer::its::ieee1609dot2::basetypes::SubjectAssurance
use bouncycastle::oer::its::ieee1609dot2::basetypes::ValidityPeriod
use std::collection

class ToBeSignedCertificate {

    static public func getInstance(o: Any): ToBeSignedCertificate {
    if (o instanceof ToBeSignedCertificate)        {
            return (ToBeSignedCertificate) {
        o
    }
    if (o != null)        {
            return new ToBeSignedCertificate(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getId(): CertificateId {
    return id
    }

    public func getCracaId(): HashedId3 {
    return cracaId
    }

    public func getCrlSeries(): CrlSeries {
    return crlSeries
    }

    public func getValidityPeriod(): ValidityPeriod {
    return validityPeriod
    }

    public func getRegion(): GeographicRegion {
    return region
    }

    public func getAssuranceLevel(): SubjectAssurance {
    return assuranceLevel
    }

    public func getAppPermissions(): SequenceOfPsidSsp {
    return appPermissions
    }

    public func getCertIssuePermissions(): SequenceOfPsidGroupPermissions {
    return certIssuePermissions
    }

    public func getCertRequestPermissions(): SequenceOfPsidGroupPermissions {
    return certRequestPermissions
    }

    public func getCanRequestRollover(): ASN1Null {
    return canRequestRollover
    }

    public func getEncryptionKey(): PublicEncryptionKey {
    return encryptionKey
    }

    public func getVerifyKeyIndicator(): VerificationKeyIndicator {
    return verifyKeyIndicator
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(            id,            cracaId,            crlSeries,            validityPeriod,            OEROptional.getInstance(region),            OEROptional.getInstance(assuranceLevel),            OEROptional.getInstance(appPermissions),            OEROptional.getInstance(certIssuePermissions),            OEROptional.getInstance(certRequestPermissions),            OEROptional.getInstance(canRequestRollover),            OEROptional.getInstance(encryptionKey),            verifyKeyIndicator)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setId(id: CertificateId): Builder {
    this.id = id
    return this
    }

    public func setCracaId(cracaId: HashedId3): Builder {
    this.cracaId = (HashedId3)cracaId
    return this
    }

    public func setCrlSeries(crlSeries: CrlSeries): Builder {
    this.crlSeries = crlSeries
    return this
    }

    public func setValidityPeriod(validityPeriod: ValidityPeriod): Builder {
    this.validityPeriod = validityPeriod
    return this
    }

    public func setRegion(region: GeographicRegion): Builder {
    this.region = region
    return this
    }

    public func setAssuranceLevel(assuranceLevel: SubjectAssurance): Builder {
    this.assuranceLevel = assuranceLevel
    return this
    }

    public func setAppPermissions(appPermissions: SequenceOfPsidSsp): Builder {
    this.appPermissions = appPermissions
    return this
    }

    public func setCertIssuePermissions(certIssuePermissions: SequenceOfPsidGroupPermissions): Builder {
    this.certIssuePermissions = certIssuePermissions
    return this
    }

    public func setCertRequestPermissions(certRequestPermissions: SequenceOfPsidGroupPermissions): Builder {
    this.certRequestPermissions = certRequestPermissions
    return this
    }

    public func setCanRequestRollover(): Builder {
    this.canRequestRollover = DERNull.INSTANCE
    return this
    }

    public func setEncryptionKey(encryptionKey: PublicEncryptionKey): Builder {
    this.encryptionKey = encryptionKey
    return this
    }

    public func setVerifyKeyIndicator(verifyKeyIndicator: VerificationKeyIndicator): Builder {
    this.verifyKeyIndicator = verifyKeyIndicator
    return this
    }

    public func createToBeSignedCertificate(): ToBeSignedCertificate {
    return ToBeSignedCertificate(id,                cracaId,                crlSeries,                validityPeriod,                region,                assuranceLevel,                appPermissions,                certIssuePermissions,                certRequestPermissions,                canRequestRollover,                encryptionKey,                verifyKeyIndicator)
    }

}