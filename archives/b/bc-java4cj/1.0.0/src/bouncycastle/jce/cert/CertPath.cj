// CertPath.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.CertPath
// 模块: bouncycastle::jce::cert

use std::collection
use std::io
use std::security

class that {

    public func readResolve(): Any {
    try            {
                ByteArrayInputStream inStream = new ByteArrayInputStream(data);
                CertificateFactory cf = CertificateFactory.getInstance(type);
                return cf.generateCertPath(inStream);
            }
    catch (CertificateException ce)            {
                throw new NotSerializableException(
                        " java.security.cert.CertPath: " + type);
            }
    }

    public func getType(): String {
    return type
    }

    public func equals(other: Any): Bool {
    if (!(other instanceof CertPath)) {
        return false
    }
    let otherCertPath: CertPath = (other as CertPath)
    if (!getType().equals(otherCertPath.getType())) {
        return false
    }
    return getCertificates().equals(otherCertPath.getCertificates())
    }

    public func hashCode(): Int64 {
    return getType().hashCode() * 31 + getCertificates().hashCode()
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    let certs: Array = getCertificates()
    let iter: ListIterator = certs.listIterator()
    s.append('\n').append(getType()).append(" Cert Path: length = ").append(certs.size)                .append("\n[\n")
    while (iter.hasNext())        {
            s
                    .append("=========================================================Certificate ")
                    .append(iter.nextIndex()).append('\n');
            s.append(iter.next()).append('\n');
            s
                    .append("========================================================Certificate end\n\n\n") {
    }
    s.append("\n]")
    return s.toString()
    }

    public func writeReplace(): Any {
    try        {
            return new CertPathRep(getType(), getEncoded());
        }
    catch (CertificateException ce)        {
            throw new NotSerializableException(" java.security.cert.CertPath: "
                    + getType());
        }
    }

}