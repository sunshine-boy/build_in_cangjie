// StringTokenizer.cj — 自动翻译
// 源: java.util.StringTokenizer
// 模块: java::util

use std::collection

class StringTokenizer {

    public func hasMoreTokens(): Bool {
    if (retDelims) {
        return pos < maxPos
    }
    else        {
            int next = pos;
            while (next < maxPos && isDelim(next))
            {
                next++;
            }

            return next < maxPos;
        }
    }

    public func nextToken(): String {
    var tok: String
    if (pos == maxPos)        {
            throw new NoSuchElementException("no more tokens") {
    }
    if (retDelims)        {
            if (isDelim(pos))
            {
                tok = s.slice(pos, pos + 1);
                pos++;

                return tok;
            }
        }        while (pos < maxPos && isDelim(pos)) {
        pos++
    }
    let start: Int64 = pos
    while (pos < maxPos && !isDelim(pos)) {
        pos++
    }
    if (pos < maxPos)        {
            tok = s.substring(start, pos) {
    }
    else        {
            tok = s.slice(start);
        }
    return tok
    }

    public func hasMoreElements(): Bool {
    return hasMoreTokens()
    }

    public func nextElement(): Any {
    return nextToken()
    }

    public func isDelim(index: Int64): Bool {
    let c: Rune = s[index]
    var i = 0
    while (i != delims.size) {
        if (delims[i] == c) {
            return true
        }
        i++
    }
    return false
    }

}