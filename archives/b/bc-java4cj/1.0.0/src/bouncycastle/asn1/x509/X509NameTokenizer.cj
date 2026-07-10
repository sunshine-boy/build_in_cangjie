// X509NameTokenizer.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.X509NameTokenizer
// 模块: bouncycastle::asn1::x509

class for {

    public func hasMoreTokens(): Bool {
    return index < value.size
    }

    public func nextToken(): String {
    if (index >= value.size) {
        return null
    }
    let end: Int64 = index + 1
    let quoted: Bool = false
    let escaped: Bool = false
    buf.setLength(0)
    while (end != value.size)        {
            char    c = value[end];

            if (c == '"')
            {
                if (!escaped)
                {
                    quoted = !quoted;
                }
                buf.append(c);
                escaped = false;
            }
            else
            {
                if (escaped || quoted)
                {
                    buf.append(c);
                    escaped = false;
                }
                else if (c == '\\')
                {
                    buf.append(c);
                    escaped = true;
                }
                else if (c == separator)
                {
                    break;
                }
                else
                {
                    buf.append(c) {
        }
            }
            end++
    }
    index = end
    return buf.toString()
    }

}