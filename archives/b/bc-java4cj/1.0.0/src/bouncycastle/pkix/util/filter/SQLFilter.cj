// SQLFilter.cj — 自动翻译
// 源: org.bouncycastle.pkix.util.filter.SQLFilter
// 模块: bouncycastle::pkix::util::filter

class SQLFilter {

    public func doFilter(input: String): String {
    let buf: StringBuilder = StringBuilder(input)
    let i: Int64 = 0
    while (i < buf.size)         {
            char ch = buf[i];
            switch (ch) 
            {
            case '\'':
                buf.replace(i, i+1,"\\\'");
                i += 1;
                break;
            case '\"':
                buf.replace(i, i+1,"\\\"");
                i += 1;
                break;
            case '=':
                buf.replace(i, i+1,"\\=");
                i += 1;
                break;
            case '-':
                buf.replace(i, i+1,"\\-");
                i += 1;
                break;
            case '/':
                buf.replace(i, i+1,"\\/");
                i += 1;
                break;
            case '\\':
                buf.replace(i, i+1,"\\\\");
                i += 1;
                break;
            case ';':
                buf.replace(i, i+1,"\\;");
                i += 1;
                break;
            case '\r':
                buf.replace(i, i+1,"\\r");
                i += 1;
                break;
            case '\n':
                buf.replace(i,i+1,"\\n") {
        i += 1
        break
        default:            }
            i++
    }
    return buf.toString()
    }

    public func doFilterUrl(input: String): String {
    return doFilter(input)
    }

}