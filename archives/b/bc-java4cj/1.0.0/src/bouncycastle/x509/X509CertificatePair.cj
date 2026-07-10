// X509CertificatePair.cj — 自动翻译
// 源: org.bouncycastle.x509.X509CertificatePair
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::CertificatePair
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::provider::X509CertificateObject
use std::io
use std::security

class contains {

    public func getEncoded(): Array<Int8> {
    var f: Certificate? = null
    var r: Certificate? = null
    try        {
            if (forward != null)
            {
                f = Certificate.getInstance(new ASN1InputStream(
                    forward.getEncoded()).readObject());
                if (f == null)
                {
                    throw new CertificateEncodingException("unable to get encoding for forward");
                }
            }
            if (reverse != null)
            {
                r = Certificate.getInstance(new ASN1InputStream(
                    reverse.getEncoded()).readObject());
                if (r == null)
                {
                    throw new CertificateEncodingException("unable to get encoding for reverse");
                }
            }
            return new CertificatePair(f, r).getEncoded(ASN1Encoding.DER);
        }
    catch (IllegalArgumentException e)        {
            throw new ExtCertificateEncodingException(e.toString(), e);
        }
    catch (IOException e)        {
            throw new ExtCertificateEncodingException(e.toString(), e);
        }
    }

    public func getForward(): X509Certificate {
    return forward
    }

    public func getReverse(): X509Certificate {
    return reverse
    }

    public func equals(o: Any): Bool {
    if (o == null) {
        return false
    }
    if (!(o instanceof X509CertificatePair)) {
        return false
    }
    let pair: X509CertificatePair = (o as X509CertificatePair)
    let equalReverse: Bool = true
    let equalForward: Bool = true
    if (forward != null)        {
            equalForward = this.forward.equals(pair.forward) {
    }
    else        {
            if (pair.forward != null)
            {
                equalForward = false;
            }
        }
    if (reverse != null)        {
            equalReverse = this.reverse.equals(pair.reverse) {
    }
    else        {
            if (pair.reverse != null)
            {
                equalReverse = false;
            }
        }
    return equalForward && equalReverse
    }

    public func hashCode(): Int64 {
    let hash: Int64 = -1
    if (forward != null)        {
            hash ^= forward.hashCode() {
    }
    if (reverse != null)        {
            hash *= 17;
            hash ^= reverse.hashCode() {
    }
    return hash
    }

}