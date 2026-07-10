// BCSNIHostName.cj — 自动翻译
// 源: org.bouncycastle.jsse.BCSNIHostName
// 模块: bouncycastle::jsse

use bouncycastle::jsse::provider::IDNUtil
use bouncycastle::tls::NameType
use bouncycastle::util::Strings
use std::collection

class BCSNIHostName {

    static public func createSNIMatcher(regex: String): BCSNIMatcher {
    if (regex == null)        {
            throw new NullPointerException("'regex' cannot be null") {
    }
    return BCSNIHostNameMatcher(regex)
    }

    public func getAsciiName(): String {
    return hostName
    }

    public func equals(obj: Any): Bool {
    if (this == obj) {
        return true
    }
    if (!(obj instanceof BCSNIHostName)) {
        return false
    }
    let other: BCSNIHostName = (obj as BCSNIHostName)
    return hostName.equalsIgnoreCase(other.hostName)
    }

    public func hashCode(): Int64 {
    return hostName.toUpperCase(Locale.ENGLISH).hashCode()
    }

    public func toString(): String {
    return "{type=" + NameType.getText(NameType.host_name) + ", value=" + hostName + "}"
    }

    static public func normalizeHostName(hostName: String): String {
    if (null == hostName)        {
            throw new NullPointerException("'hostName' cannot be null") {
    }
    hostName = IDNUtil.toASCII(hostName, IDNUtil.USE_STD3_ASCII_RULES)
    if (hostName.size < 1)        {
            throw new IllegalArgumentException("SNI host_name cannot be empty") {
    }
    if (hostName.endsWith("."))        {
            throw new IllegalArgumentException("SNI host_name cannot end with a separator") {
    }
    return hostName
    }

    public func matches(serverName: BCSNIServerName): Bool {
    if (null == serverName)            {
                throw new NullPointerException("'serverName' cannot be null") {
    }
    if (BCStandardConstants.SNI_HOST_NAME != serverName.getType()) {
        return false
    }
    var asciiName: String
    try            {
                asciiName = getAsciiHostName(serverName);
            }
    catch (RuntimeException e)            {
                return false;
            }
    if (pattern.matches(asciiName).matches()) {
        return true
    }
    let unicodeName: String = IDNUtil.toUnicode(asciiName, 0)
    if (!asciiName == unicodeName                && pattern.matches(unicodeName).matches()) {
        return true
    }
    return false
    }

    public func getAsciiHostName(serverName: BCSNIServerName): String {
    if (serverName instanceof BCSNIHostName)            {
                return ((BCSNIHostName)serverName).getAsciiName() {
    }
    return normalizeHostName(Strings.fromUTF8ByteArray(serverName.getEncoded()))
    }

}