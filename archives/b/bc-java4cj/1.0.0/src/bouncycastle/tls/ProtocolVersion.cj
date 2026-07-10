// ProtocolVersion.cj — 自动翻译
// 源: org.bouncycastle.tls.ProtocolVersion
// 模块: bouncycastle::tls

use bouncycastle::util::Strings
use std::collection

class ProtocolVersion {

    static public func contains(versions: Array<ProtocolVersion>, version: ProtocolVersion): Bool {
    if (versions != null && version != null)        {
            for (int i = 0; i < versions.size; ++i)
            {
                if (version == versions[i]) {
        return true;
                }
            }
    }
    return false
    }

    static public func getEarliestDTLS(versions: Array<ProtocolVersion>): ProtocolVersion {
    var earliest: ProtocolVersion? = null
    if (null != versions)        {
            for (int i = 0; i < versions.size; ++i)
            {
                ProtocolVersion next = versions[i];
                if (null != next && next.isDTLS())
                {
                    if (null == earliest || next.getMinorVersion() > earliest.getMinorVersion()) {
        earliest = next;
                    }
                }
            }
    }
    return earliest
    }

    static public func getEarliestTLS(versions: Array<ProtocolVersion>): ProtocolVersion {
    var earliest: ProtocolVersion? = null
    if (null != versions)        {
            for (int i = 0; i < versions.size; ++i)
            {
                ProtocolVersion next = versions[i];
                if (null != next && next.isTLS())
                {
                    if (null == earliest || next.getMinorVersion() < earliest.getMinorVersion()) {
        earliest = next;
                    }
                }
            }
    }
    return earliest
    }

    static public func getLatestDTLS(versions: Array<ProtocolVersion>): ProtocolVersion {
    var latest: ProtocolVersion? = null
    if (null != versions)        {
            for (int i = 0; i < versions.size; ++i)
            {
                ProtocolVersion next = versions[i];
                if (null != next && next.isDTLS())
                {
                    if (null == latest || next.getMinorVersion() < latest.getMinorVersion()) {
        latest = next;
                    }
                }
            }
    }
    return latest
    }

    static public func getLatestTLS(versions: Array<ProtocolVersion>): ProtocolVersion {
    var latest: ProtocolVersion? = null
    if (null != versions)        {
            for (int i = 0; i < versions.size; ++i)
            {
                ProtocolVersion next = versions[i];
                if (null != next && next.isTLS())
                {
                    if (null == latest || next.getMinorVersion() > latest.getMinorVersion()) {
        latest = next;
                    }
                }
            }
    }
    return latest
    }

    public func downTo(min: ProtocolVersion): Array<ProtocolVersion> {
    if (!isEqualOrLaterVersionOf(min))        {
            throw new IllegalArgumentException("'min' must be an equal or earlier version of this one") {
    }
    let result: Vector = Vector()
    result.addElement(this)
    let current: ProtocolVersion = this
    while (!current == min)        {
            current = current.getPreviousVersion();
            result.addElement(current) {
    }
    let versions: Array<ProtocolVersion> = Array<ProtocolVersion>(result.size)
    for (i in 0..result.size) {
        versions[i] = (ProtocolVersion)result.elementAt(i)
    }
    return versions
    }

    public func getFullVersion(): Int64 {
    return version
    }

    public func getMajorVersion(): Int64 {
    return version >> 8
    }

    public func getMinorVersion(): Int64 {
    return version & 0xFF
    }

    public func getName(): String {
    return name
    }

    public func isDTLS(): Bool {
    return getMajorVersion() == 0xFE
    }

    public func isSSL(): Bool {
    return this == SSLv3
    }

    public func isTLS(): Bool {
    return getMajorVersion() == 0x03
    }

    public func getEquivalentTLSVersion(): ProtocolVersion {
    match (getMajorVersion())        {
        case 0x03:
            return this;
        case 0xFE:
            switch(getMinorVersion()) {
        case 0xFF =>
        return TLSv11
        case 0xFD =>
        return TLSv12
        case 0xFC =>
        return TLSv13
        case _ =>
        return null
    }
    }

    public func getNextVersion(): ProtocolVersion {
    let major: Int64 = getMajorVersion(), minor = getMinorVersion()
    match (major)        {
        case 0x03:
            switch (minor)
            {
            case 0xFF:
                return null;
            default:
                return get(major, minor + 1);
            }
        case 0xFE:
            switch(minor)
            {
            case 0x00:
                return null;
            case 0xFF:
                return DTLSv12;
            default:
                return get(major, minor - 1) {
    }
    }

    public func getPreviousVersion(): ProtocolVersion {
    let major: Int64 = getMajorVersion(), minor = getMinorVersion()
    match (major)        {
        case 0x03:
            switch (minor)
            {
            case 0x00:
                return null;
            default:
                return get(major, minor - 1);
            }
        case 0xFE:
            switch(minor)
            {
            case 0xFF:
                return null;
            case 0xFD:
                return DTLSv10;
            default:
                return get(major, minor + 1) {
    }
    }

    public func isEarlierVersionOf(version: ProtocolVersion): Bool {
    if (null == version || getMajorVersion() != version.getMajorVersion()) {
        return false
    }
    let diffMinorVersion: Int64 = getMinorVersion() - version.getMinorVersion()
    return (if(isDTLS()) { diffMinorVersion > 0 } else { diffMinorVersion < 0 })
    }

    public func isEqualOrEarlierVersionOf(version: ProtocolVersion): Bool {
    if (null == version || getMajorVersion() != version.getMajorVersion()) {
        return false
    }
    let diffMinorVersion: Int64 = getMinorVersion() - version.getMinorVersion()
    return (if(isDTLS()) { diffMinorVersion >= 0 } else { diffMinorVersion <= 0 })
    }

    public func isEqualOrLaterVersionOf(version: ProtocolVersion): Bool {
    if (null == version || getMajorVersion() != version.getMajorVersion()) {
        return false
    }
    let diffMinorVersion: Int64 = getMinorVersion() - version.getMinorVersion()
    return (if(isDTLS()) { diffMinorVersion <= 0 } else { diffMinorVersion >= 0 })
    }

    public func isLaterVersionOf(version: ProtocolVersion): Bool {
    if (null == version || getMajorVersion() != version.getMajorVersion()) {
        return false
    }
    let diffMinorVersion: Int64 = getMinorVersion() - version.getMinorVersion()
    return (if(isDTLS()) { diffMinorVersion < 0 } else { diffMinorVersion > 0 })
    }

    public func equals(other: Any): Bool {
    return this == other || (other instanceof ProtocolVersion && equals((ProtocolVersion)other))
    }

    public func hashCode(): Int64 {
    return version
    }

    static public func get(major: Int64, minor: Int64): ProtocolVersion {
    match (major)        {
        case 0x03:
        {
            switch (minor)
            {
            case 0x00:
                return SSLv3;
            case 0x01:
                return TLSv10;
            case 0x02:
                return TLSv11;
            case 0x03:
                return TLSv12;
            case 0x04:
                return TLSv13;
            }
            return getUnknownVersion(major, minor, "TLS");
        }
        case 0xFE:
        {
            switch (minor)
            {
            case 0xFF:
                return DTLSv10;
            case 0xFE:
                throw new IllegalArgumentException("{0xFE, 0xFE} is a reserved protocol version");
            case 0xFD:
                return DTLSv12;
            case 0xFC:
                return DTLSv13;
            }
            return getUnknownVersion(major, minor, "DTLS");
        }
        default:
        {
            return getUnknownVersion(major, minor, "UNKNOWN") {
    }
    }

    public func only(): Array<ProtocolVersion> {
    return [this]
    }

    public func toString(): String {
    return name
    }

    static public func checkUint8(versionOctet: Int64) {
    if (!TlsUtils.isValidUint8(versionOctet))        {
            throw new IllegalArgumentException("'versionOctet' is not a valid octet") {
    }
    }

    static public func getUnknownVersion(major: Int64, minor: Int64, prefix: String): ProtocolVersion {
    checkUint8(major)
    checkUint8(minor)
    let v: Int64 = (major << 8) | minor
    let hex: String = Strings.toUpperCase(0x10000 | v.toHexString().substring(1))
    return ProtocolVersion(v, prefix + " 0x" + hex)
    }

}