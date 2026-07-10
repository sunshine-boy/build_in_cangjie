// ITSValidityPeriod.cj — 自动翻译
// 源: org.bouncycastle.its.ITSValidityPeriod
// 模块: bouncycastle::its

use bouncycastle::asn1::ASN1Integer
use bouncycastle::oer::its::ieee1609dot2::basetypes::Duration
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time32
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT16
use bouncycastle::oer::its::ieee1609dot2::basetypes::ValidityPeriod
use std::collection

class ITSValidityPeriod {

    public func plusYears(years: Int64): ITSValidityPeriod {
    return new ITSValidityPeriod(startDate, years, Unit.years)
    }

    public func plusSixtyHours(periods: Int64): ITSValidityPeriod {
    return new ITSValidityPeriod(startDate, periods, Unit.sixtyHours)
    }

    static public func from(startDate: Date): Builder {
    return Builder(startDate)
    }

    public func getStartDate(): Date {
    return Date(startDate)
    }

    public func toASN1Structure(): ValidityPeriod {
    return ValidityPeriod.builder()            .setStart(new Time32(startDate / 1000))            .setDuration(new Duration(timeUnit.unitTag, duration)).createValidityPeriod()
    }

}