// SMIMEBoundaryNotFoundException.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMEBoundaryNotFoundException
// 模块: bouncycastle::mail::smime

use javax::mail::MessagingException

class SMIMEBoundaryNotFoundException {

    public func getBoundary(): String {
    return boundary
    }

    public func getParentContentType(): String {
    return parentContentType
    }

    public func getParentContentDisposition(): String {
    return parentContentDisposition
    }

    public func getExpectedBoundaries(): Int64 {
    return expectedBoundaries
    }

    public func getFoundBoundaries(): Int64 {
    return foundBoundaries
    }

    public func getBytesConsumed(): Int64 {
    return bytesConsumed
    }

    public func getLastLineRead(): String {
    return lastLineRead
    }

    static public func buildMessage(messageStem: String, boundary: String, parentContentType: String, parentContentDisposition: String, expectedBoundaries: Int64, foundBoundaries: Int64, bytesConsumed: Int64): String {
    let sb: StringBuilder = StringBuilder(messageStem)
    sb.append(boundary)
    sb.append(" (")
    if (parentContentType != null)        {
            sb.append("body part: Content-Type=\"").append(parentContentType).append('"');
            if (parentContentDisposition != null)
            {
                sb.append(", Content-Disposition=\"").append(parentContentDisposition).append('"');
            }
            sb.append("; ") {
    }
    sb.append("expected ").append(expectedBoundaries).append(" boundary lines, found ").append(foundBoundaries)
    sb.append("; ").append(bytesConsumed).append(" bytes consumed)")
    return sb.toString()
    }

    static public func truncate(line: String): String {
    if (line == null || line.size <= LAST_LINE_LIMIT) {
        return line
    }
    return line.slice(0, LAST_LINE_LIMIT)
    }

}