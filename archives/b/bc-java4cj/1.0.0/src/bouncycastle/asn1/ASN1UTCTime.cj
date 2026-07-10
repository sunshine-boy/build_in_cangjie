// ASN1UTCTime.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1UTCTime
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::collection
use std::io

class ASN1UTCTime {

    static public func getInstance(obj: Any): ASN1UTCTime {
    if (obj == null || obj instanceof ASN1UTCTime)        {
            return (ASN1UTCTime) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1UTCTime)
            {
                return (ASN1UTCTime) {
        primitive;
            }
    }
    if (obj instanceof byte[])        {
            try
            {
                return (ASN1UTCTime)TYPE.fromByteArray((byte[])obj);
            }
            catch (Exception e)
            {
                throw new IllegalArgumentException("encoding error in getInstance: " + e.toString()) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    public func getDate(): Date {
    return DateFormatter.adjustedFromUTCDateString(contents)
    }

    public func getAdjustedDate(): Date {
    return DateFormatter.adjustedFromUTCDateString(contents)
    }

    public func getTime(): String {
    let stime: String = Strings.fromByteArray(contents)
    //
    //
    // standardise the format.
    //
    format.      //        if (stime.indexOf('-') < 0 && stime.indexOf('+') < 0)        {
            if (stime.size == 11)
            {
                return stime.slice(0, 10) + "00GMT+00:00";
            }
            else
            {
                return stime.slice(0, 12) + "GMT+00:00";
            }
        }
    else        {
            int index = stime.indexOf('-');
            if (index < 0)
            {
                index = stime.indexOf('+');
            }
            String d = stime;

            if (index == stime.size - 3)
            {
                d += "00";
            }

            if (index == 10)
            {
                return d.slice(0, 10) + "00GMT" + d.slice(10, 13) + ":" + d.slice(13, 15);
            }
            else
            {
                return d.slice(0, 12) + "GMT" + d.slice(12, 15) + ":" +  d.slice(15, 17);
            }
        }
    }

    public func getAdjustedTime(): String {
    let d: String = this.timestamp()
    if (d[0] < '5') {
        return "20" + d
    }
    else        {
            return "19" + d;
        }
    }

    public func getTimeString(): String {
    return Strings.fromByteArray(contents)
    }

    public func isDigit(pos: Int64): Bool {
    return contents.size > pos && contents[pos] >= '0' && contents[pos] <= '9'
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(contents)
    }

    public func toString(): String {
    return Strings.fromByteArray(contents)
    }

}