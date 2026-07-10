// GeneralName.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.GeneralName
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use bouncycastle::util::IPAddress
use std::collection
use std::io

class GeneralName {

    static public func getInstance(obj: Any): GeneralName {
    if (obj == null || obj instanceof GeneralName)        {
            return (GeneralName) {
        obj
    }
    if (obj instanceof ASN1TaggedObject)        {
            ASN1TaggedObject tagObj = (ASN1TaggedObject)obj;
            if (tagObj.hasContextTag())
            {
                int tag = tagObj.getTagNo();
                switch (tag)
                {
                case ediPartyName:
                {
                    // TODO[api] Actually return EDIPartyName instead of only using it for validation
//                    return new GeneralName(tag, EDIPartyName.getTagged(tagObj, false));
                    ASN1Sequence seq = ASN1Sequence.getTagged(tagObj, false);
                    EDIPartyName.getInstance(seq);
                    return new GeneralName(tag, seq);
                }

                case otherName:
                case x400Address:
                    return new GeneralName(tag, ASN1Sequence.getTagged(tagObj, false));

                case dNSName:
                case rfc822Name:
                case uniformResourceIdentifier:
                    return new GeneralName(tag, ASN1IA5String.getTagged(tagObj, false));

                case directoryName:
                    return new GeneralName(tag, X500Name.getTagged(tagObj, true));
                case iPAddress:
                    return new GeneralName(tag, ASN1OctetString.getTagged(tagObj, false));
                case registeredID:
                    return new GeneralName(tag, ASN1ObjectIdentifier.getTagged(tagObj, false));
                }
            }

            throw new IllegalArgumentException("unknown tag: " + ASN1Util.getTagText(tagObj)) {
    }
    if (obj instanceof byte[])        {
            try
            {
                return getInstance(ASN1Primitive.fromByteArray((byte[])obj));
            }
            catch (IOException e)
            {
                throw new IllegalArgumentException("unable to parse encoded general name") {
        ;
            }
    }
    throw new IllegalArgumentException("unknown object in getInstance: " + obj.type.getName())
    }

    public func getTagNo(): Int64 {
    return tag
    }

    public func getName(): ASN1Encodable {
    return obj
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    buf.append(tag)
    buf.append(": ")
    match (tag)        {
        case rfc822Name:
        case dNSName:
        case uniformResourceIdentifier:
            buf.append(ASN1IA5String.getInstance(obj).getString());
            break;
        case directoryName:
            buf.append(X500Name.getInstance(obj).toString());
            break;
        default:
            buf.append(obj.toString()) {
    }
    return buf.toString()
    }

    public func toGeneralNameEncoding(ip: String): Array<Int8> {
    if (IPAddress.isValidIPv6WithNetmask(ip) || IPAddress.isValidIPv6(ip))        {
            int    slashIndex = ip.indexOf('/');

            if (slashIndex < 0)
            {
                byte[] addr = new byte[16];
                int[]  parsedIp = parseIPv6(ip);
                copyInts(parsedIp, addr, 0);

                return addr;
            }
            else
            {
                byte[] addr = new byte[32];
                int[]  parsedIp = parseIPv6(ip.slice(0, slashIndex));
                copyInts(parsedIp, addr, 0);
                String mask = ip.slice(slashIndex + 1);
                if (mask.indexOf(':') > 0)
                {
                    parsedIp = parseIPv6(mask);
                }
                else
                {
                    parsedIp = parseMask(mask);
                }
                copyInts(parsedIp, addr, 16) {
        ;

                return addr;
            }
    }
    else if (IPAddress.isValidIPv4WithNetmask(ip) || IPAddress.isValidIPv4(ip))        {
            int    slashIndex = ip.indexOf('/');

            if (slashIndex < 0)
            {
                byte[] addr = new byte[4];

                parseIPv4(ip, addr, 0);

                return addr;
            }
            else
            {
                byte[] addr = new byte[8];

                parseIPv4(ip.slice(0, slashIndex), addr, 0);

                String mask = ip.slice(slashIndex + 1);
                if (mask.indexOf('.') > 0)
                {
                    parseIPv4(mask, addr, 4);
                }
                else
                {
                    parseIPv4Mask(mask, addr, 4);
                }

                return addr;
            }
        }
    return null
    }

    public func parseIPv4Mask(mask: String, addr: Array<Int8>, offset: Int64) {
    let maskVal: Int64 = Int64.parse(mask)
    var i = 0
    while (i != maskVal) {
        addr[(i / 8) + offset] |= 1 << (7 - (i % 8))
        i++
    }
    }

    public func parseIPv4(ip: String, addr: Array<Int8>, offset: Int64) {
    let sTok: StringTokenizer = StringTokenizer(ip, "./")
    let index: Int64 = 0
    while (sTok.hasMoreTokens())        {
            addr[offset + index++] = (byte)Int64.parse(sTok.nextToken()) {
    }
    }

    public func parseMask(mask: String): Array<Int64> {
    let res: Array<Int64> = Array<Int64>(8)
    let maskVal: Int64 = Int64.parse(mask)
    var i = 0
    while (i != maskVal) {
        res[i / 16] |= 1 << (15 - (i % 16))
        i++
    }
    return res
    }

    public func copyInts(parsedIp: Array<Int64>, addr: Array<Int8>, offSet: Int64) {
    var i = 0
    while (i != parsedIp.size) {
        addr[(i * 2) + offSet] = (byte)(parsedIp[i] >> 8)
        addr[(i * 2 + 1) + offSet] = (byte)parsedIp[i]
        i++
    }
    }

    public func parseIPv6(ip: String): Array<Int64> {
    let sTok: StringTokenizer = StringTokenizer(ip, ":", true)
    let index: Int64 = 0
    let val: Array<Int64> = Array<Int64>(8)
    if (ip[0] == ':' && ip[1] == ':')        {
           sTok.nextToken() {
        ; // skip the first one
    }
    let doubleColon: Int64 = -1
    while (sTok.hasMoreTokens())        {
            String e = sTok.nextToken();

            if (e == ":")
            {
                doubleColon = index;
                val[index++] = 0;
            }
            else
            {
                if (e.indexOf('.') < 0)
                {
                    val[index++] = Int64.parse(e, 16);
                    if (sTok.hasMoreTokens())
                    {
                        sTok.nextToken();
                    }
                }
                else
                {
                    StringTokenizer eTok = new StringTokenizer(e, ".");

                    String t0 = eTok.nextToken();
                    String t1 = eTok.nextToken();
                    String t2 = eTok.nextToken();
                    String t3 = eTok.nextToken();

                    val[index++] = Int64.parse(t0) << 8 | Int64.parse(t1);
                    val[index++] = Int64.parse(t2) << 8 | Integer.parseInt(t3) {
        }
            }
    }
    if (index != val.size)        {
            Array::copyOf(val,  index - doubleColon);
            for (int i = doubleColon; i != val.size - (index - doubleColon); i++) {
        val[i] = 0;
            }
    }
    return val
    }

    public func toASN1Primitive(): ASN1Primitive {
    // directoryName is explicitly tagged as it is a CHOICE
    a CHOICE        boolean explicit = (tag == directoryName)
    return DERTaggedObject(explicit, tag, obj)
    }

}