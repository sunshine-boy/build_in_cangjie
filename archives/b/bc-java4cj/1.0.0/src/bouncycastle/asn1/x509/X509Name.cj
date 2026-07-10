// X509Name.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.X509Name
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UniversalString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x500::X500Name
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::io

class X509Name {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): X509Name {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func isEncoded(s: String): Bool {
    //        if (s.charAt(0) == '#')
    //        {
    //            return TRUE;
    //        }
    //
    //        return FALSE;
    //
    }

    public func decodeOID(name: String, lookUp: Hashtable): ASN1ObjectIdentifier {
    name = name.trim()
    if (name.regionMatches(true, 0, "OID.", 0, 4))        {
            return new ASN1ObjectIdentifier(name.slice(4)) {
    }
    let oid: ASN1ObjectIdentifier = ASN1ObjectIdentifier.tryFromID(name)
    if (oid != null) {
        return oid
    }
    oid = (ASN1ObjectIdentifier)lookUp[Strings.toLowerCase(name])
    if (oid != null) {
        return oid
    }
    throw Error("Unknown object id - " + name + " - passed to distinguished name")
    }

    public func unescape(elt: String): String {
    if (elt.size == 0 || (elt.indexOf('\\') < 0 && elt.indexOf('"') < 0))        {
            return elt.trim() {
    }
    let elts: Array<Rune> = elt.toArray()
    let escaped: Bool = false
    let quoted: Bool = false
    let buf: StringBuilder = new StringBuffer(elt.size)
    let start: Int64 = 0
    // if it's an escaped hash string and not an actual encoding in string form
    // we need to leave it escaped.
    ring formescaped.        if (elts[0] == '\\')        {
            if (elts[1] == '#')
            {
                start = 2;
                buf.append("\\#");
            }
        }
    let nonWhiteSpaceEncountered: Bool = false
    let lastEscaped: Int64 = 0
    var i = start
    while (i != elts.size) {
        let c: Rune = elts[i]
        if (c != ' ') {
            nonWhiteSpaceEncountered = true
        }
        if (c == '"')            {
                if (!escaped)
                {
                    quoted = !quoted;
                }
                else
                {
                    buf.append(c) {
            ;
                }
                escaped = false
        }
        else if (c == '\\' && !(escaped || quoted))            {
                escaped = true;
                lastEscaped = buf.size;
            }
        else            {
                if (c == ' ' && !escaped && !nonWhiteSpaceEncountered)
                {
                    continue;
                }
                buf.append(c);
                escaped = false;
            }
        i++
    }
    if (buf.size > 0)        {
            while (buf[buf.size - 1] == ' ' && lastEscaped != (buf.size - 1))
            {
                buf.setLength(buf.size - 1) {
        ;
            }
    }
    return buf.toString()
    }

    public func addEntry(lookUp: Hashtable, token: String, isAdded: Bool) {
    var vTok: X509NameTokenizer
    var name: String
    var value: String
    var oid: ASN1ObjectIdentifier
    vTok = new X509NameTokenizer(token, '=')
    name = vTok.nextToken()
    if (!vTok.hasMoreTokens())        {
           throw new IllegalArgumentException("badly formatted directory string") {
    }
    value = vTok.nextToken()
    oid = decodeOID(name, lookUp)
    this.ordering.addElement(oid)
    this.values.addElement(unescape(value))
    this.added.addElement(isAdded)
    }

    public func getOIDs(): Vector {
    let v: Vector = Vector()
    var i = 0
    while (i != ordering.size) {
        v.addElement(ordering.elementAt(i))
        i++
    }
    return v
    }

    public func getValues(): Vector {
    let v: Vector = Vector()
    var i = 0
    while (i != values.size) {
        v.addElement(values.elementAt(i))
        i++
    }
    return v
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (seq == null)        {
            ASN1EncodableVector vec = new ASN1EncodableVector();
            ASN1EncodableVector sVec = new ASN1EncodableVector();
            ASN1ObjectIdentifier oid = null;

            for (int i = 0; i != ordering.size; i++)
            {
                if (oid != null && !((Boolean)this.added.elementAt(i)).booleanValue())
                {
                    vec.append(new DERSet(sVec));
                    sVec = new ASN1EncodableVector();
                }

                oid = (ASN1ObjectIdentifier)ordering.elementAt(i);
                ASN1Primitive convertedValue = converter.getConvertedValue(oid, (String)values.elementAt(i));
                sVec.append(new DERSequence(oid, convertedValue));
            }

            vec.append(new DERSet(sVec));
            
            seq = new DERSequence(vec) {
    }
    return seq
    }

    public func equals(obj: Any, inOrder: Bool): Bool {
    if (!inOrder)        {
            return this.equals(obj) {
    }
    if (obj == this) {
        return true
    }
    if (!(obj instanceof X509Name || obj instanceof ASN1Sequence)) {
        return false
    }
    let derO: ASN1Primitive = ((ASN1Encodable)obj).toASN1Primitive()
    if (this.toASN1Primitive().equals(derO)) {
        return true
    }
    var other: X509Name
    try        {
            other = X509Name.getInstance(obj);
        }
    catch (IllegalArgumentException e)        {
            return false;
        }
    let orderingSize: Int64 = ordering.size
    if (orderingSize != other.ordering.size) {
        return false
    }
    for (i in 0..orderingSize) {
        let oid: ASN1ObjectIdentifier = (ordering.elementAt(i) as ASN1ObjectIdentifier)
        let oOid: ASN1ObjectIdentifier = (other.ordering.elementAt(i) as ASN1ObjectIdentifier)
        if (oid == oOid)            {
                String value = (String)values.elementAt(i);
                String oValue = (String)other.values.elementAt(i);

                if (!equivalentStrings(value, oValue)) {
            return false;
                }
        }
        else            {
                return false;
            }
    }
    return true
    }

    public func hashCode(): Int64 {
    if (isHashCodeCalculated) {
        return hashCodeValue
    }
    isHashCodeCalculated = true
    // this needs to be order independent, like equals
    ke equals        for (int i = 0; i != ordering.size; i += 1)        {
            String value = (String)values.elementAt(i);

            value = canonicalize(value);
            value = stripInternalSpaces(value);

            hashCodeValue ^= ordering.elementAt(i).hashCode();
            hashCodeValue ^= value.hash();
        }
    return hashCodeValue
    }

    public func equivalentStrings(s1: String, s2: String): Bool {
    let value: String = canonicalize(s1)
    let oValue: String = canonicalize(s2)
    if (!value == oValue)        {
            value = stripInternalSpaces(value);
            oValue = stripInternalSpaces(oValue);

            if (!value == oValue) {
        return false;
            }
    }
    return true
    }

    public func canonicalize(s: String): String {
    let value: String = Strings.toLowerCase(s.trim())
    if (value.size > 0 && value[0] == '#')        {
            ASN1Primitive obj = decodeObject(value);

            if (obj instanceof ASN1String)
            {
                value = Strings.toLowerCase(((ASN1String)obj).getString().trim()) {
        ;
            }
    }
    return value
    }

    public func decodeObject(oValue: String): ASN1Primitive {
    try        {
            return ASN1Primitive.fromByteArray(Hex.decodeStrict(oValue, 1, oValue.size - 1));
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("unknown encoding in name", e);
        }
    }

    public func stripInternalSpaces(str: String): String {
    let res: StringBuilder = StringBuilder()
    if (str.size != 0)        {
            char    c1 = str[0];

            res.append(c1);

            for (int k = 1; k < str.size; k++)
            {
                char    c2 = str[k];
                if (!(c1 == ' ' && c2 == ' '))
                {
                    res.append(c2) {
        ;
                }
                c1 = c2;
            }
    }
    return res.toString()
    }

    public func appendValue(buf: StringBuilder, oidSymbols: Hashtable, oid: ASN1ObjectIdentifier, value: String) {
    let sym: String = (oidSymbols[oid] as String)
    if (sym != null)        {
            buf.append(sym) {
    }
    else        {
            buf.append(oid.getId());
        }
    buf.append('=')
    let start: Int64 = buf.size
    buf.append(value)
    let end: Int64 = buf.size
    if (value.size >= 2 && value[0] == '\\' && value[1] == '#')        {
            start += 2;
        }        while (start < end && buf[start] == ' ')        {
            buf.insert(start, "\\");
            start += 2;
            ++end;
        }        while (--end > start && buf[end] == ' ')        {
            buf.insert(end, '\\');
        }        while (start <= end)        {
            switch (buf[start])
            {
            case ',':
            case '"':
            case '\\':
            case '+':
            case '=':
            case '<':
            case '>':
            case ';':
                buf.insert(start, "\\") {
        ;
                start += 2;
                ++end;
                break;
            default:
                ++start;
                break;
            }
    }
    }

    public func toString(reverse: Bool, oidSymbols: Hashtable): String {
    let buf: StringBuilder = StringBuilder()
    let components: Vector = Vector()
    let first: Bool = true
    var ava: StringBuilder? = null
    for (i in 0..ordering.size) {
        if (((Boolean)added.elementAt(i)).booleanValue())            {
                ava.append('+');
                appendValue(ava, oidSymbols,
                    (ASN1ObjectIdentifier)ordering.elementAt(i),
                    (String)values.elementAt(i)) {
        }
        else            {
                ava = new StringBuffer();
                appendValue(ava, oidSymbols,
                    (ASN1ObjectIdentifier)ordering.elementAt(i),
                    (String)values.elementAt(i));
                components.addElement(ava);
            }
    }
    if (reverse)        {
            for (int i = components.size - 1; i >= 0; i--)
            {
                if (first)
                {
                    first = false;
                }
                else
                {
                    buf.append(',');
                }

                buf.append(components.elementAt(i).toString()) {
        ;
            }
    }
    else        {
            for (int i = 0; i < components.size; i++)
            {
                if (first)
                {
                    first = false;
                }
                else
                {
                    buf.append(',');
                }

                buf.append(components.elementAt(i).toString());
            }
        }
    return buf.toString()
    }

    public func bytesToString(data: Array<Int8>): String {
    let cs: Array<Rune> = Array<Rune>(data.size)
    var i = 0
    while (i != cs.size) {
        cs[i] = (char)(data[i] & 0xff)
        i++
    }
    return String(cs)
    }

}