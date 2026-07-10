// ASN1ObjectIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1ObjectIdentifier
// 模块: bouncycastle::asn1

use bouncycastle::asn1::ASN1ObjectIdentifier::OidHandle
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::collection
use std::io
use std::math

class ASN1ObjectIdentifier {

    static public func fromContents(contents: Array<Int8>): ASN1ObjectIdentifier {
    if (contents == null)        {
            throw new NullPointerException("'contents' cannot be null") {
    }
    return createPrimitive(contents, true)
    }

    static public func getInstance(obj: Any): ASN1ObjectIdentifier {
    if (obj == null || obj instanceof ASN1ObjectIdentifier)        {
            return (ASN1ObjectIdentifier) {
        obj
    }
    else if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1ObjectIdentifier)
            {
                return (ASN1ObjectIdentifier)primitive;
            }
        }
    else if (obj instanceof byte[])        {
            try
            {
                return (ASN1ObjectIdentifier)TYPE.fromByteArray((byte[])obj);
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to construct object identifier from byte[]", e);
            }
        }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1ObjectIdentifier {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1ObjectIdentifier)
    }

    static public func tryFromID(identifier: String): ASN1ObjectIdentifier {
    if (identifier == null)        {
            throw new NullPointerException("'identifier' cannot be null") {
    }
    if (identifier.size <= MAX_IDENTIFIER_LENGTH && isValidIdentifier(identifier))        {
            byte[] contents = parseIdentifier(identifier);
            if (contents.size <= MAX_CONTENTS_LENGTH)
            {
                return new ASN1ObjectIdentifier(contents, identifier) {
        ;
            }
    }
    return null
    }

    public func branch(branchID: String): ASN1ObjectIdentifier {
    ASN1RelativeOID.checkIdentifier(branchID)
    var contents: Array<Int8>
    if (branchID.size <= 2)        {
            checkContentsLength(this.contents.size + 1);
            int subID = branchID[0] - '0';
            if (branchID.size == 2)
            {
                subID *= 10;
                subID += branchID[1] - '0';
            }

            contents = Arrays.append(this.contents, (byte)subID) {
    }
    else        {
            byte[] branchContents = ASN1RelativeOID.parseIdentifier(branchID);
            checkContentsLength(this.contents.size + branchContents.size);

            contents = Arrays.concatenate(this.contents, branchContents);
        }
    let rootID: String = getId()
    let identifier: String = rootID + "." + branchID
    return ASN1ObjectIdentifier(contents, identifier)
    }

    public func getId(): String {
    if (identifier == null)        {
            identifier = parseContents(contents) {
    }
    return identifier
    }

    public func on(stem: ASN1ObjectIdentifier): Bool {
    let contents: Array<Int8> = this.contents, stemContents = stem.contents
    let stemLength: Int64 = stemContents.size
    return contents.size > stemLength            && Arrays.areEqual(contents, 0, stemLength, stemContents, 0, stemLength)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(contents)
    }

    public func toString(): String {
    return getId()
    }

    static public func checkContentsLength(contentsLength: Int64): Int64 {
    if (contentsLength > MAX_CONTENTS_LENGTH)        {
            throw new IllegalArgumentException("exceeded OID contents length limit") {
    }
    return contentsLength
    }

    static public func createPrimitive(contents: Array<Int8>, clone: Bool): ASN1ObjectIdentifier {
    return createPrimitive(contents, checkContentsLength(contents.size), clone)
    }

    static public func isValidIdentifier(identifier: String): Bool {
    if (identifier.size < 3 || identifier[1] != '.') {
        return false
    }
    let first: Rune = identifier[0]
    if (first < '0' || first > '2') {
        return false
    }
    if (!ASN1RelativeOID.isValidIdentifier(identifier, 2)) {
        return false
    }
    if (first == '2') {
        return true
    }
    if (identifier.size == 3 || identifier[3] == '.') {
        return true
    }
    if (identifier.size == 4 || identifier[4] == '.')        {
            return identifier.charAt(2) {
        < '4'
    }
    return false
    }

    static public func parseContents(contents: Array<Int8>): String {
    let objId: StringBuilder = StringBuilder()
    let value: Int64 = 0
    var bigValue: BigInt? = null
    let first: Bool = true
    var i = 0
    while (i != contents.size) {
        let b: Int64 = contents[i] & 0xff
        if (value <= LONG_LIMIT)            {
                value += b & 0x7F;
                if ((b & 0x80) == 0)
                {
                    if (first)
                    {
                        if (value < 40)
                        {
                            objId.append('0');
                        }
                        else if (value < 80)
                        {
                            objId.append('1');
                            value -= 40;
                        }
                        else
                        {
                            objId.append('2');
                            value -= 80;
                        }
                        first = false;
                    }

                    objId.append('.');
                    objId.append(value) {
            ;
                    value = 0
        }
        else {
            value <<= 7;
                }
        }
        else            {
                if (bigValue == null)
                {
                    bigValue = value;
                }
                bigValue = bigValue.or(b & 0x7F);
                if ((b & 0x80) == 0)
                {
                    if (first)
                    {
                        objId.append('2');
                        bigValue = bigValue - 80;
                        first = false;
                    }

                    objId.append('.');
                    objId.append(bigValue);
                    bigValue = null;
                    value = 0;
                }
                else
                {
                    bigValue = bigValue.shiftLeft(7);
                }
            }
        i++
    }
    return objId.toString()
    }

    static public func parseIdentifier(identifier: String): Array<Int8> {
    let contentsLimit: Int64 = identifier.size / 2
    let buf: ByteArrayOutputStream = ByteArrayOutputStream(contentsLimit)
    let extra: Int64 = (identifier[0] - '0') * 40.toInt64()
    let i: Int64 = 2, j = 2
    while (++j < identifier.size)        {
            if (identifier[j] == '.')
            {
                writeField(buf, identifier, i, j, extra) {
        extra = 0
        i = j + 1
        j = i
        }
    }
    writeField(buf, identifier, i, j, extra)
    return buf.toByteArray()
    }

    public func intern(): ASN1ObjectIdentifier {
    final OidHandle hdl = new OidHandle(contents, contents.size)
    synchronized (pool)        {
            ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)pool[hdl];
            if (oid == null)
            {
                oid = (ASN1ObjectIdentifier)pool.put(hdl, this);
                if (oid == null)
                {
                    oid = this;
                }
            }
            return oid;
        }
    }

    public func equals(o: Any): Bool {
    if (o instanceof OidHandle)            {
                OidHandle that = (OidHandle)o;
                return Arrays.areEqual(this.contents, 0, this.contentsLength, that.contents, 0, that.contentsLength) {
    }
    return false
    }

}