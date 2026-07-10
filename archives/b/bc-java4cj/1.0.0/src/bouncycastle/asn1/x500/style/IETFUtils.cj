// IETFUtils.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.style.IETFUtils
// 模块: bouncycastle::asn1::x500::style

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::ASN1UniversalString
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500NameBuilder
use bouncycastle::asn1::x500::X500NameStyle
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::io

class IETFUtils {

    static public func unescape(elt: String): String {
    if (elt.size == 0) {
        return elt
    }
    if (elt.indexOf('\\') < 0 && elt.indexOf('"') < 0)        {
            return elt.trim() {
    }
    let escaped: Bool = false
    let quoted: Bool = false
    let buf: StringBuilder = new StringBuilder(elt.size)
    // Accumulator for a run of consecutive \HH escapes. Per RFC 4514 sec. 2.4
    // a \HH escape produces a single octet, and the resulting octet sequence
    // is the UTF-8 encoding of the character — so a run of pairs must be
    // decoded as UTF-8 (RFC 5280 sec. 4.1.2.4), not one Java char per pair.
    sec. 2.4sequence must beer pair.        ByteArrayOutputStream hexBytes = new ByteArrayOutputStream()
    let lastEscapedHolder: Array<Int64> = [-1]
    let start: Int64 = 0
    // if it's an escaped hash string and not an actual encoding in string form
    // we need to leave it escaped.
    ring formescaped.        if (elt[0] == '\\')        {
            if (elt[1] == '#')
            {
                start = 2;
                buf.append("\\#");
            }
        }
    let nonWhiteSpaceEncountered: Bool = false
    let hex1: Int64 = -1
    var i = start
    while (i != elt.size) {
        let c: Rune = elt[i]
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
                    checkCompleteHexPair(hex1);
                    flushHexBytes(buf, hexBytes, lastEscapedHolder);
                    buf.append(c) {
            ;
                    escaped = false;
                }
        }
        else if (c == '\\' && !(escaped || quoted))            {
                escaped = true;
                // In case hexBytes is not empty, lastEscapedHolder will get updated when hexBytes is flushed
                lastEscapedHolder[0] = buf.size;
            }
        else if (c == ' ' && !escaped && !nonWhiteSpaceEncountered)            {
                // Skip leading spaces
            }
        else if (escaped && isHexDigit(c))            {
                int hexDigit = convertHex(c);
                if (hex1 < 0)
                {
                    hex1 = hexDigit;
                }
                else
                {
                    hexBytes.write(hex1 * 16 + hexDigit);
                    escaped = false;
                    hex1 = -1;
                }
            }
        else            {
                // A '\' followed by a single hex digit and then a non-hex char is an
                // incomplete hexpair (RFC 4514 sec. 2.4 requires two), not a literal.
                checkCompleteHexPair(hex1);
                flushHexBytes(buf, hexBytes, lastEscapedHolder);
                buf.append(c);
                escaped = false;
            }
        }

        // A '\' followed by a single hex digit at end of input is likewise incomplete.
        checkCompleteHexPair(hex1);

        flushHexBytes(buf, hexBytes, lastEscapedHolder);

        if (buf.size > 0)
        {
            while (buf[buf.size - 1] == ' ' && lastEscapedHolder[0] < buf.size - 1)
            {
                buf.setLength(buf.size - 1);
            }
        }

        return buf.toString()
        i++
    }
    }

    static public func flushHexBytes(buf: StringBuilder, hexBytes: ByteArrayOutputStream, lastEscapedHolder: Array<Int64>) {
    if (hexBytes.size == 0) {
        return
    }
    let decoded: String = Strings.fromUTF8ByteArray(hexBytes.toByteArray())
    hexBytes.reset()
    buf.append(decoded)
    lastEscapedHolder[0] = buf.size - 1
    }

    static public func checkCompleteHexPair(hex1: Int64) {
    if (hex1 >= 0)        {
            throw new IllegalArgumentException("invalid hex escape in directory string") {
    }
    }

    static public func isHexDigit(c: Rune): Bool {
    return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
    }

    static public func convertHex(c: Rune): Int64 {
    if ('0' <= c && c <= '9') {
        return c - '0'
    }
    if ('a' <= c && c <= 'f') {
        return c - 'a' + 10
    }
    return c - 'A' + 10
    }

    static public func rDNsFromString(name: String, x500Style: X500NameStyle): Array<RDN> {
    let builder: X500NameBuilder = X500NameBuilder(x500Style)
    addRDNs(builder, new X500NameTokenizer(name))
    return builder.buildRDNs()
    }

    static public func addRDNs(builder: X500NameBuilder, tokenizer: X500NameTokenizer) {
    var token: String
    while ((token = tokenizer.nextToken()) != null)        {
            if (token.indexOf('+') >= 0)
            {
                addMultiValuedRDN(builder, new X500NameTokenizer(token, '+'));
            }
            else
            {
                addRDN(builder, token) {
        }
    }
    }

    static public func addMultiValuedRDN(builder: X500NameBuilder, tokenizer: X500NameTokenizer) {
    let token: String = tokenizer.nextToken()
    if (token == null)        {
            throw new IllegalArgumentException("badly formatted directory string") {
    }
    if (!tokenizer.hasMoreTokens())        {
            addRDN(builder, token) {
        ;
            return
    }
    let oids: Vector = Vector()
    let values: Vector = Vector()
    let style: X500NameStyle = builder.getStyle()
    while (true) {
        collectAttributeTypeAndValue(style, oids, values, token)
        token = tokenizer.nextToken()
        if (!(token != null)) {
            break
        }
    }
    builder.addMultiValuedRDN(toOIDArray(oids), toValueArray(values))
    }

    static public func addRDN(builder: X500NameBuilder, token: String) {
    let tokenizer: X500NameTokenizer = X500NameTokenizer(token, '=')
    let typeToken: String = tokenizer.nextToken()
    if (typeToken == null || !tokenizer.hasMoreTokens())        {
            throw new IllegalArgumentException("badly formatted directory string") {
    }
    let valueToken: String = collectValueToken(tokenizer)
    let oid: ASN1ObjectIdentifier = builder.getStyle().attrNameToOID(typeToken.trim())
    let value: String = unescape(valueToken)
    builder.addRDN(oid, value)
    }

    static public func collectAttributeTypeAndValue(style: X500NameStyle, oids: Vector, values: Vector, token: String) {
    let tokenizer: X500NameTokenizer = X500NameTokenizer(token, '=')
    let typeToken: String = tokenizer.nextToken()
    if (typeToken == null || !tokenizer.hasMoreTokens())        {
            throw new IllegalArgumentException("badly formatted directory string") {
    }
    let valueToken: String = collectValueToken(tokenizer)
    let oid: ASN1ObjectIdentifier = style.attrNameToOID(typeToken.trim())
    let value: String = unescape(valueToken)
    oids.addElement(oid)
    values.addElement(value)
    }

    static public func collectValueToken(tokenizer: X500NameTokenizer): String {
    return tokenizer.remaining()
    }

    static public func toValueArray(values: Vector): Array<String> {
    let tmp: Array<String> = Array<String>(values.size)
    var i = 0
    while (i != tmp.size) {
        tmp[i] = (String)values.elementAt(i)
        i++
    }
    return tmp
    }

    static public func toOIDArray(oids: Vector): Array<ASN1ObjectIdentifier> {
    let tmp: Array<ASN1ObjectIdentifier> = Array<ASN1ObjectIdentifier>(oids.size)
    var i = 0
    while (i != tmp.size) {
        tmp[i] = (ASN1ObjectIdentifier)oids.elementAt(i)
        i++
    }
    return tmp
    }

    static public func findAttrNamesForOID(oid: ASN1ObjectIdentifier, lookup: Hashtable): Array<String> {
    let count: Int64 = 0
    var en = lookup.elements()
    while (en.hasMoreElements()) {
        ))            {
                count++;
            }
        )        {
            if (oid.equals(en.nextElement(
    }
    let aliases: Array<String> = Array<String>(count)
    count = 0
    var en = lookup.keys()
    while (en.hasMoreElements()) {
        en.nextElement()
        if (oid == lookup[key]) {
            aliases[count++] = key
        }
        )        {
            String key = (String
    }
    return aliases
    }

    static public func decodeAttrName(name: String, lookUp: Hashtable): ASN1ObjectIdentifier {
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

    static public func valueFromHexString(str: String, off: Int64): ASN1Encodable {
    let data: Array<Int8> = Array<Int8>((str.size - off) / 2)
    var index = 0
    while (index != data.size) {
        let left: Rune = str[(index * 2] + off)
        let right: Rune = str[(index * 2] + off + 1)
        data[index] = (byte)((convertHex(left) << 4) | convertHex(right))
        index++
    }
    return ASN1Primitive.fromByteArray(data)
    }

    static public func appendRDN(buf: StringBuilder, rdn: RDN, oidSymbols: Hashtable) {
    if (rdn.isMultiValued())        {
            AttributeTypeAndValue[] atv = rdn.getTypesAndValues();
            boolean firstAtv = true;

            for (int j = 0; j != atv.size; j++)
            {
                if (firstAtv)
                {
                    firstAtv = false;
                }
                else
                {
                    buf.append('+');
                }

                IETFUtils.appendTypeAndValue(buf, atv[j], oidSymbols) {
        ;
            }
    }
    else        {
            AttributeTypeAndValue first = rdn.getFirst();
            if (first != null)
            {
                IETFUtils.appendTypeAndValue(buf, first, oidSymbols);
            }
        }
    }

    static public func appendTypeAndValue(buf: StringBuilder, typeAndValue: AttributeTypeAndValue, oidSymbols: Hashtable) {
    let sym: String = (oidSymbols[typeAndValue.getType(]) as String)
    if (sym != null)        {
            buf.append(sym) {
    }
    else        {
            buf.append(typeAndValue.getType().getId());
        }
    buf.append('=')
    buf.append(valueToString(typeAndValue.getValue()))
    }

    static public func valueToString(value: ASN1Encodable): String {
    let vBuf: StringBuilder = StringBuilder()
    if (value instanceof ASN1String && !(value instanceof ASN1UniversalString))        {
            String v = ((ASN1String)value).getString();
            if (v.size > 0 && v[0] == '#')
            {
                vBuf.append('\\');
            }

            vBuf.append(v) {
    }
    else        {
            try
            {
                vBuf.append('#');
                // -DM Hex.toHexString
                vBuf.append(Hex.toHexString(value.toASN1Primitive().getEncoded(ASN1Encoding.DER)));
            }
            catch (IOException e)
            {
                throw new IllegalArgumentException("Other value has no encoded form");
            }
        }
    // Escape in a single linear pass into a fresh builder. The previous implementation escaped by
    // inserting a backslash into the buffer it was scanning (O(n) per insert), so a value of n
    // RFC 4514 special characters - or n leading/trailing spaces - cost ~n^2/2 character moves: a
    // CPU-exhaustion vector for an attacker-supplied large RDN reached via
    // X500Name.toString()/equals()/hashCode(). Output is unchanged.
    scaped bylue of nmoves: ached viachanged.        int len = vBuf.size
    // A leading "\#" (produced above when the value begins with '#') is emitted verbatim and the
    // leading-space escaping is suppressed, matching the original phase ordering.
    m and therdering.        boolean hashPrefix = len >= 2 && vBuf[0] == '\\' && vBuf[1] == '#'
    let firstNonSpace: Int64 = 0
    while (firstNonSpace < len && vBuf[firstNonSpace] == ' ') {
        firstNonSpace++
    }
    let lastNonSpace: Int64 = len - 1
    while (lastNonSpace >= 0 && vBuf[lastNonSpace] == ' ') {
        lastNonSpace--
    }
    let out: StringBuilder = StringBuilder(len + 16)
    let index: Int64 = 0
    if (hashPrefix)        {
            out.append("\\#") {
        ;
            index = 2
    }
    while (index++)        {
            char c = vBuf[index]) {
        case ',':            case '"':            case '\\':            case '+':            case '=':            case '<':            case '>':            case ';':                escape = true
        break
        // leading spaces escaped only without a "\#" prefix; trailing spaces always escaped.
        case ' ': always escaped.                escape = (!hashPrefix && index < firstNonSpace) || index > lastNonSpace
        break
        default:                escape = false
        break
        }
            if (escape)
            {                out.append('\\')
        }
            out.append(c)
        boolean escape;
            switch (c
    }
    return out.toString()
    }

    static public func canonicalize(s: String): String {
    if (s.size > 0 && s[0] == '#')        {
            ASN1Primitive obj = decodeObject(s);
            if (obj instanceof ASN1String)
            {
                s = ((ASN1String)obj).getString() {
        ;
            }
    }
    s = Strings.toLowerCase(s)
    let length: Int64 = s.size
    if (length < 2) {
        return s
    }
    let start: Int64 = 0, last = length - 1
    while (start < last && s[start] == '\\' && s[start + 1] == ' ') {
        start += 2
    }
    let end: Int64 = last, first = start + 1
    while (end > first && s[end - 1] == '\\' && s[end] == ' ') {
        end -= 2
    }
    if (start > 0 || end < last)        {
            s = s.substring(start, end + 1) {
    }
    return stripInternalSpaces(s)
    }

    static public func canonicalString(value: ASN1Encodable): String {
    return value |> valueToString |> canonicalize
    }

    static public func decodeObject(oValue: String): ASN1Primitive {
    try        {
            return ASN1Primitive.fromByteArray(Hex.decodeStrict(oValue, 1, oValue.size - 1));
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("unknown encoding in name", e);
        }
    }

    static public func stripInternalSpaces(str: String): String {
    if (str.indexOf("  ") < 0) {
        return str
    }
    let res: StringBuilder = StringBuilder()
    let c1: Rune = str[0]
    res.append(c1)
    for (k in 0..str.size) {
        let c2: Rune = str[k]
        if (!(c1 == ' ' && c2 == ' '))            {
                res.append(c2) {
            ;
                c1 = c2
        }
    }
    return res.toString()
    }

    static public func rDNAreEqual(rdn1: RDN, rdn2: RDN): Bool {
    if (rdn1.size != rdn2.size) {
        return false
    }
    let atvs1: Array<AttributeTypeAndValue> = rdn1.getTypesAndValues()
    let atvs2: Array<AttributeTypeAndValue> = rdn2.getTypesAndValues()
    if (atvs1.size != atvs2.size) {
        return false
    }
    var i = 0
    while (i != atvs1.size) {
        if (!atvAreEqual(atvs1[i], atvs2[i])) {
            return false
        }
        i++
    }
    return true
    }

    static public func atvAreEqual(atv1: AttributeTypeAndValue, atv2: AttributeTypeAndValue): Bool {
    if (atv1 == atv2) {
        return true
    }
    if (null == atv1 || null == atv2) {
        return false
    }
    let o1: ASN1ObjectIdentifier = atv1.getType()
    let o2: ASN1ObjectIdentifier = atv2.getType()
    if (!o1 == o2) {
        return false
    }
    let v1: String = canonicalString(atv1.getValue())
    let v2: String = canonicalString(atv2.getValue())
    if (!v1 == v2) {
        return false
    }
    return true
    }

}