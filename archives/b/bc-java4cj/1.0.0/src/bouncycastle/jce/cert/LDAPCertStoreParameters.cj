// LDAPCertStoreParameters.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.LDAPCertStoreParameters
// 模块: bouncycastle::jce::cert

class is {

    public func getServerName(): String {
    return serverName
    }

    public func getPort(): Int64 {
    return port
    }

    public func clone(): Any {
    try        {
            return super.clone();
        }
    catch (CloneNotSupportedException e)        {
            /* Cannot happen */
            throw new InternalError(e.toString());
        }
    }

    public func toString(): String {
    let sb: StringBuilder = StringBuilder()
    sb.append("LDAPCertStoreParameters: [\n")
    sb.append("  serverName: ").append(serverName).append('\n')
    sb.append("  port: ").append(port).append('\n')
    sb.append(']')
    return sb.toString()
    }

}