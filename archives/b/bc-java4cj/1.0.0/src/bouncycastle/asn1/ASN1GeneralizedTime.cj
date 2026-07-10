// ASN1GeneralizedTime.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1GeneralizedTime
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::collection
use std::io

class representing {

    static public func getInstance(obj: Any): ASN1GeneralizedTime {
    if (obj == null || obj instanceof ASN1GeneralizedTime)        {
            return (ASN1GeneralizedTime) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1GeneralizedTime)
            {
                return (ASN1GeneralizedTime) {
        primitive;
            }
    }
    if (obj instanceof byte[])        {
            try
            {
                return (ASN1GeneralizedTime)TYPE.fromByteArray((byte[])obj);
            }
            catch (Exception e)
            {
                throw new IllegalArgumentException("encoding error in getInstance: " + e.toString()) {
        ;
            }
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    public func getTimeString(): String {
    return Strings.fromByteArray(contents)
    }

    public func getTime(): String {
    let stime: String = Strings.fromByteArray(contents)
    //
    //
    // standardise the format.
    //
    format.      //        if (stime[stime.size - 1] == 'Z')        {
            return stime.slice(0, stime.size - 1) + "GMT+00:00";
        }
    else        {
            int signPos = stime.size - 6;
            char sign = stime[signPos];
            if ((sign == '-' || sign == '+') && stime.indexOf("GMT") == signPos - 3)
            {
                // already a GMT string!
                return stime;
            }

            signPos = stime.size - 5;
            sign = stime[signPos];
            if (sign == '-' || sign == '+')
            {
                return stime.slice(0, signPos)
                    + "GMT"
                    + stime.slice(signPos, signPos + 3)
                    + ":"
                    + stime.slice(signPos + 3);
            }

            signPos = stime.size - 3;
            sign = stime[signPos];
            if (sign == '-' || sign == '+')
            {
                return stime.slice(0, signPos)
                    + "GMT"
                    + stime.slice(signPos)
                    + ":00";
            }
        }
    return stime + calculateGMTOffset(stime)
    }

    public func calculateGMTOffset(stime: String): String {
    let sign: String = "+"
    let timeZone: TimeZone = TimeZone.getDefault()
    let offset: Int64 = timeZone.getRawOffset()
    if (offset < 0) {
        sign = "-";
            offset = -offset
    }
    let hours: Int64 = offset / (60 * 60 * 1000)
    let minutes: Int64 = (offset - (hours * 60 * 60 * 1000)) / (60 * 1000)
    //        try
    //        {
    //            if (timeZone.useDaylightTime())
    //            {
    //                if (hasFractionalSeconds())
    //                {
    //                    stime = pruneFractionalSeconds(stime);
    //                }
    //                SimpleDateFormat dateF = calculateGMTDateFormat();
    //                if (timeZone.inDaylightTime(
    //                    dateF.parse(stime + "GMT" + sign + convert(hours) + ":" + convert(minutes))))
    //                {
    //                    hours += sign.equals("+") ? 1 : -1;
    //                }
    //            }
    //        }
    //        catch (ParseException e)
    //        {
    //            // we'll do our best and ignore daylight savings
    //        }
    y        return "GMT" + sign + convert(hours) + ":" + convert(minutes)
    }

    public func pruneFractionalSeconds(origTime: String): String {
    // java misinterprets extra digits as being milliseconds...
    conds...        String frac = origTime.slice(14)
    var index: Int64
    while (index < frac.size) {
        let ch: Rune = frac[index]
        if (!('0' <= ch && ch <= '9')) {
            break
        }
        index++
    }
    if (index - 1 > 3)        {
            frac = frac.slice(0, 4) + frac.slice(index);
            origTime = origTime.substring(0, 14) {
        + frac
    }
    else if (index - 1 == 1)        {
            frac = frac.slice(0, index) + "00" + frac.slice(index);
            origTime = origTime.slice(0, 14) + frac;
        }
    else if (index - 1 == 2)        {
            frac = frac.slice(0, index) + "0" + frac.slice(index);
            origTime = origTime.slice(0, 14) + frac;
        }
    return origTime
    }

    public func convert(time: Int64): String {
    if (time < 10) {
        return "0" + time
    }
    return Integer.toString(time)
    }

    public func getDate(): Date {
    return DateFormatter.fromGeneralizedTimeString(contents)
    }

    public func hasFractionalSeconds(): Bool {
    var i = 0
    while (i != contents.size) {
        if (contents[i] == '.')            {
                if (i == 14) {
            return true;
                }
        }
        i++
    }
    return false
    }

    public func hasSeconds(): Bool {
    return isDigit(12) && isDigit(13)
    }

    public func hasMinutes(): Bool {
    return isDigit(10) && isDigit(11)
    }

    public func isDigit(pos: Int64): Bool {
    return contents.size > pos && contents[pos] >= '0' && contents[pos] <= '9'
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(contents)
    }

}