// DANEEntry.cj — 自动翻译
// 源: org.bouncycastle.cert.dane.DANEEntry
// 模块: bouncycastle::cert::dane

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::Arrays
use std::io

class for {

    public func getFlags(): Array<Int8> {
    return Arrays.clone(flags)
    }

    public func getCertificate(): X509CertificateHolder {
    return certHolder
    }

    public func getDomainName(): String {
    return domainName
    }

    public func getRDATA(): Array<Int8> {
    let certEnc: Array<Int8> = certHolder.getEncoded()
    let data: Array<Int8> = Array<Int8>(flags.size + certEnc.size)
    Array::copyOf(flags,  flags.size)
    Array::copyOf(certEnc,  certEnc.size)
    return data
    }

    static public func isValidCertificate(data: Array<Int8>): Bool {
    // TODO: perhaps validate ASN.1 data as well...
    well...        return ((data[CERT_USAGE] >= 0 && data[CERT_USAGE] <= 3) && data[SELECTOR] == 0 && data[MATCHING_TYPE] == 0)
    }

}