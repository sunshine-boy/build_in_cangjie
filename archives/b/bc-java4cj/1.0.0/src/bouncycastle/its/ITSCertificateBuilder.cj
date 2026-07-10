// ITSCertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.its.ITSCertificateBuilder
// 模块: bouncycastle::its

use bouncycastle::asn1::ASN1Integer
use bouncycastle::oer::its::ieee1609dot2::PsidGroupPermissions
use bouncycastle::oer::its::ieee1609dot2::SequenceOfPsidGroupPermissions
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use bouncycastle::oer::its::ieee1609dot2::basetypes::CrlSeries
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId3
use bouncycastle::oer::its::ieee1609dot2::basetypes::PsidSsp
use bouncycastle::oer::its::ieee1609dot2::basetypes::SequenceOfPsidSsp
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class ITSCertificateBuilder {

    public func getIssuer(): ITSCertificate {
    return issuer
    }

    public func setVersion(version: Int64): ITSCertificateBuilder {
    this.version = new UINT8(version)
    return this
    }

    public func setCracaId(cracaId: Array<Int8>): ITSCertificateBuilder {
    this.cracaId = new HashedId3(cracaId)
    this.tbsCertificateBuilder.setCracaId(this.cracaId)
    return this
    }

    public func setCrlSeries(crlSeries: Int64): ITSCertificateBuilder {
    this.crlSeries = new CrlSeries(crlSeries)
    this.tbsCertificateBuilder.setCrlSeries(this.crlSeries)
    return this
    }

    public func setValidityPeriod(validityPeriod: ITSValidityPeriod): ITSCertificateBuilder {
    tbsCertificateBuilder.setValidityPeriod(validityPeriod.toASN1Structure())
    return this
    }

    public func setCertIssuePermissions(permissions: PsidGroupPermissions...): ITSCertificateBuilder {
    tbsCertificateBuilder.setCertIssuePermissions(            SequenceOfPsidGroupPermissions.builder().addGroupPermission(permissions).createSequenceOfPsidGroupPermissions())
    return this
    }

    public func setAppPermissions(psidSsps: PsidSsp...): ITSCertificateBuilder {
    SequenceOfPsidSsp.Builder bldr = SequenceOfPsidSsp.builder()
    var i = 0
    while (i != psidSsps.size) {
        bldr.setItem(psidSsps[i])
        i++
    }
    tbsCertificateBuilder.setAppPermissions(bldr.createSequenceOfPsidSsp())
    return this
    }

}