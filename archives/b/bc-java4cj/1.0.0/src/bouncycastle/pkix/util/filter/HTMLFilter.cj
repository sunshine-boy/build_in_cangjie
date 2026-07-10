// HTMLFilter.cj — 自动翻译
// 源: org.bouncycastle.pkix.util.filter.HTMLFilter
// 模块: bouncycastle::pkix::util::filter

class HTMLFilter {

    public func doFilter(input: String): String {
    let buf: StringBuilder = StringBuilder(input)
    let i: Int64 = 0
    while (i < buf.size)         {
            char ch = buf[i];
            switch (ch)
            {
            case '<':
                buf.replace(i, i+1,"&#60");
                break;
            case '>':
                buf.replace(i, i+1,"&#62");
                break;
            case '(':
                buf.replace(i, i+1,"&#40");
                break;
            case ')':
                buf.replace(i, i+1,"&#41");
                break;
            case '#':
                buf.replace(i, i+1,"&#35");
                break;
            case '&':
                buf.replace(i, i+1,"&#38");
                break;
            case '\"':
                buf.replace(i, i+1,"&#34");
                break;
            case '\'':
                buf.replace(i, i+1,"&#39");
                break;
            case '%':
                buf.replace(i, i+1,"&#37");
                break;
            case ';':
                buf.replace(i, i+1,"&#59");
                break;
            case '+':
                buf.replace(i, i+1,"&#43");
                break;
            case '-':
                buf.replace(i,i+1,"&#45") {
        break
        default:                i -= 3
        }
            i += 4
    }
    return buf.toString()
    }

    public func doFilterUrl(input: String): String {
    return doFilter(input)
    }

}